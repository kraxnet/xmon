# frozen_string_literal: true

require "net/http"
require "json"
require "securerandom"
require "time"
require "uri"
require "date"
require "set"
require "digest"
require "tempfile"

# Replayable evaluator for ezrecon raw scan events.
#
# Reads raw observation events from `recon-scan` bucket,
# replays them chronologically, tracks entity state, and emits
# derived analytical events to `recon-eval` bucket whenever
# a meaningful change is detected.
#
# The evaluator is a pure function over the raw scan stream:
#
#   f(raw_scan_events[0..N]) → derived_events[0..M]
#
# Replay procedure:
#   1. Pass replay: true to rewind progress without deleting stored analysis
#   2. Run ezrecon.evaluate
#   3. Evaluator reads ALL raw events from the beginning
#   4. Rebuilds state, appends only outcomes missing from the eval streams
#
# This allows adding new detection rules and applying them
# retroactively to the entire scan history.
#
# Derived events:
#
#   Domain:
#     DomainNameserversChanged  — NS set differs from previous scan
#     DomainExpiringSoon        — domain expires within threshold
#
#   Hostname:
#     HostnameAddressChanged    — IP address set differs (added/removed)
#     HostnameBecameUnreachable — was resolvable, now NXDOMAIN
#     HostnameRecovered         — was NXDOMAIN, now resolvable
#
#   Endpoint (TLS):
#     CertificateChanged        — different cert serial on same endpoint
#     CertificateExpiringSoon   — cert expires within threshold
#     EndpointBecameReachable   — was refused/timeout, now accessible
#     EndpointBecameUnreachable — was accessible, now refused/timeout
#
#   Certificate (cross-entity):
#     SharedCertificateDetected — same DER SHA-256 on reachable endpoints
#
class EzreconEvaluator
  SCAN_BUCKET = "recon-scan"
  EVAL_BUCKET = "recon-eval"

  CERT_EXPIRY_WARN_DAYS   = 30
  DOMAIN_EXPIRY_WARN_DAYS = 30
  VERSION_HEADERS = %w[server x-powered-by x-aspnet-version x-aspnetmvc-version x-generator x-version x-app-version via].freeze

  REACHABLE_STATUSES   = %w[ok].freeze
  UNREACHABLE_STATUSES = %w[refused timeout socket_timeout unreachable
                            connect_timeout ssl_error reset read_timeout
                            no_header].freeze

  def initialize(base_url:, project_id:, checkpoint_path: ".eval_checkpoint.json", replay: false)
    @base_url        = base_url
    @project_id      = project_id
    @checkpoint_path = checkpoint_path
    @replay          = replay
    @checkpoint      = replay ? {} : load_checkpoint
    @stats           = Hash.new(0)
    @cert_endpoints  = Hash.new { |h, k| h[k] = Set.new }
    @previous_cert_endpoints = Hash.new { |h, k| h[k] = Set.new }
    @cert_observations = {}
    @existing_eval = {}
  end

  attr_reader :stats

  def run
    evaluate_domains
    evaluate_hostnames
    evaluate_tls_endpoints
    evaluate_services
    evaluate_http_endpoints
    detect_shared_certificates
    save_checkpoint

    @stats.transform_keys(&:to_s).merge(
      "checkpoint_path" => @checkpoint_path,
      "replay"          => @replay,
    )
  end

  private

  # ─── Domain Evaluation ───────────────────────────────────────────

  def evaluate_domains
    Xmon::Inventory::Page["domain"].each do |page|
      stream_key = "DomainScan/#{page.id}"
      events = read_stream(SCAN_BUCKET, "DomainScan", page.id)
      next if events.empty?

      already_processed = @checkpoint[stream_key] || 0
      state = {}

      events.each_with_index do |event, i|
        p = event["payload"]
        old_ns = state[:nameservers]

        valid_dns = !p["dns_status"] || %w[ok nxdomain].include?(p["dns_status"])
        valid_rdap = !p["rdap_query_status"] || p["rdap_query_status"] == "ok"
        previous_registration = state.select { |key, _value| %i[registrant registrar expires].include?(key) }
        state[:nameservers] = p["nameservers"] if valid_dns && p["nameservers"]
        if valid_rdap
          %w[registrant registrar expires].each { |key| state[key.to_sym] = p[key] unless p[key].nil? }
        end

        next if i < already_processed

        # Nameservers changed
        if valid_dns && old_ns && p["nameservers"] && old_ns.sort != Array(p["nameservers"]).sort
          emit_eval("Domain", page.id, "DomainNameserversChanged", {
            "domain_name"     => p["domain_name"],
            "old_nameservers" => old_ns,
            "new_nameservers" => p["nameservers"],
            "source_event_id" => event["event_id"],
            "detected_at"     => now,
          })
        end

        registration = state.select { |key, _value| %i[registrant registrar expires].include?(key) }
        if valid_rdap && !previous_registration.empty? && registration != previous_registration
          emit_eval("Domain", page.id, "DomainRegistrationChanged", {
            "domain_name" => p["domain_name"],
            "previous" => previous_registration.transform_keys(&:to_s),
            "current" => registration.transform_keys(&:to_s),
            "source_event_id" => event["event_id"], "detected_at" => now
          })
        end

        # Domain expiring
        if valid_rdap && p["expires"]
          days = safe_days_until(p["expires"], p["scanned_at"] || event["occurred_at"])
          if days && days <= DOMAIN_EXPIRY_WARN_DAYS
            emit_eval("Domain", page.id, days.negative? ? "DomainExpired" : "DomainExpiringSoon", {
              "domain_name"     => p["domain_name"],
              "expires"         => p["expires"],
              "days_remaining"  => days,
              "source_event_id" => event["event_id"],
              "detected_at"     => now,
            })
          end
        end
      end

      @checkpoint[stream_key] = events.length
    end
  end

  # ─── Hostname Evaluation ─────────────────────────────────────────

  def evaluate_hostnames
    Xmon::Inventory::Page["hostname"].each do |page|
      stream_key = "HostnameScan/#{page.id}"
      events = read_stream(SCAN_BUCKET, "HostnameScan", page.id)
      next if events.empty?

      already_processed = @checkpoint[stream_key] || 0
      state = { addresses: Set.new, dns_status: nil }

      events.each_with_index do |event, i|
        p = event["payload"]
        old_addresses = state[:addresses].dup
        old_status    = state[:dns_status]

        new_addresses = Set.new(Array(p["addresses"]))
        new_status    = p["dns_status"]
        next unless %w[ok up no_records nxdomain].include?(new_status)

        state[:addresses]  = new_addresses
        state[:dns_status] = new_status

        next if i < already_processed

        # Address changed
        if old_status && new_addresses != old_addresses
          added   = (new_addresses - old_addresses).to_a.sort
          removed = (old_addresses - new_addresses).to_a.sort
          emit_eval("Hostname", page.id, "HostnameAddressChanged", {
            "hostname"          => p["hostname"],
            "added_addresses"   => added,
            "removed_addresses" => removed,
            "current_addresses" => new_addresses.to_a.sort,
            "source_event_id"   => event["event_id"],
            "detected_at"       => now,
          })
        end

        # Became unreachable (had addresses, now NXDOMAIN)
        if old_status && old_status != "nxdomain" && new_status == "nxdomain"
          emit_eval("Hostname", page.id, "HostnameBecameUnreachable", {
            "hostname"           => p["hostname"],
            "previous_addresses" => old_addresses.to_a.sort,
            "source_event_id"    => event["event_id"],
            "detected_at"        => now,
          })
        end

        # Recovered (was NXDOMAIN, now has addresses)
        if old_status == "nxdomain" && new_status != "nxdomain" && new_addresses.any?
          emit_eval("Hostname", page.id, "HostnameRecovered", {
            "hostname"        => p["hostname"],
            "addresses"       => new_addresses.to_a.sort,
            "source_event_id" => event["event_id"],
            "detected_at"     => now,
          })
        end
      end

      @checkpoint[stream_key] = events.length
    end
  end

  # ─── TLS Endpoint Evaluation ─────────────────────────────────────

  def evaluate_tls_endpoints
    endpoint_ids = collect_tls_endpoint_ids

    endpoint_ids.each do |endpoint_id|
      stream_key = "TlsScan/#{endpoint_id}"
      events = read_stream(SCAN_BUCKET, "TlsScan", endpoint_id)
      next if events.empty?

      already_processed = @checkpoint[stream_key] || 0
      state = { cert_serial: nil, cert_sha256: nil, tls_status: nil }
      processed_state = {}

      events.each_with_index do |event, i|
        p = event["payload"]
        old_serial = state[:cert_serial]
        old_status = state[:tls_status]
        old_sha = state[:cert_sha256]
        old_headers = state[:http_headers]

        new_serial = p["cert_serial"]
        new_status = p["tls_status"]

        if new_status == "ok"
          state[:cert_serial] = new_serial
          state[:cert_sha256] = p["cert_sha256"]
        end
        state[:tls_status]  = new_status
        if p["http_status"] == "ok"
          state[:http_headers] = p["http_headers"]
        elsif !p["http_status"] && new_status == "ok" && p["server"]
          state[:http_headers] = {"server" => [p["server"]]}
        end
        if i < already_processed
          processed_state = state.dup
          next
        end

        # Certificate changed
        changed = if old_sha && p["cert_sha256"]
          old_sha != p["cert_sha256"]
        else
          old_serial && new_serial && old_serial != new_serial
        end
        if new_status == "ok" && changed
          emit_eval("Endpoint", endpoint_id, "CertificateChanged", {
            "ip"              => p["ip"],
            "port"            => p["port"],
            "hostname"        => p["hostname"],
            "old_cert_serial" => old_serial,
            "new_cert_serial" => new_serial,
            "old_cert_sha256" => old_sha,
            "new_cert_sha256" => p["cert_sha256"],
            "source_event_id" => event["event_id"],
            "detected_at"     => now,
          }.compact)
        end
        emit_header_change("Endpoint", endpoint_id, old_headers, p, event) if p["http_status"] == "ok"

        # Endpoint reachability change
        was_reachable   = REACHABLE_STATUSES.include?(old_status)
        is_reachable    = REACHABLE_STATUSES.include?(new_status)
        was_unreachable = UNREACHABLE_STATUSES.include?(old_status)
        is_unreachable  = UNREACHABLE_STATUSES.include?(new_status)

        if was_reachable && is_unreachable
          emit_eval("Endpoint", endpoint_id, "EndpointBecameUnreachable", {
            "ip"              => p["ip"],
            "port"            => p["port"],
            "hostname"        => p["hostname"],
            "tls_status"      => new_status,
            "source_event_id" => event["event_id"],
            "detected_at"     => now,
          }.compact)
        elsif was_unreachable && is_reachable
          emit_eval("Endpoint", endpoint_id, "EndpointBecameReachable", {
            "ip"              => p["ip"],
            "port"            => p["port"],
            "hostname"        => p["hostname"],
            "source_event_id" => event["event_id"],
            "detected_at"     => now,
          }.compact)
        end

        # Certificate expiring
        if new_status == "ok" && p["cert_not_after"]
          days = safe_days_until(p["cert_not_after"], p["scanned_at"] || event["occurred_at"])
          if days && days <= CERT_EXPIRY_WARN_DAYS
            emit_eval("Endpoint", endpoint_id, days.negative? ? "CertificateExpired" : "CertificateExpiringSoon", {
              "ip"              => p["ip"],
              "port"            => p["port"],
              "hostname"        => p["hostname"],
              "cert_serial"     => new_serial,
              "cert_sha256"     => p["cert_sha256"],
              "cert_not_after"  => p["cert_not_after"],
              "days_remaining"  => days,
              "source_event_id" => event["event_id"],
              "detected_at"     => now,
            }.compact)
          end
        end
      end

      if processed_state[:tls_status] == "ok" && processed_state[:cert_sha256]
        @previous_cert_endpoints[processed_state[:cert_sha256]] << endpoint_id
      end
      if state[:tls_status] == "ok" && state[:cert_sha256]
        @cert_endpoints[state[:cert_sha256]] << endpoint_id
        @cert_observations[endpoint_id] = events.last["event_id"]
      end
      @checkpoint[stream_key] = events.length
    end
  end

  # ─── Cross-entity: Shared Certificates ───────────────────────────

  def detect_shared_certificates
    @cert_endpoints.each do |fingerprint, endpoints|
      next if endpoints.size < 2
      next if @previous_cert_endpoints[fingerprint] == endpoints

      emit_eval("Certificate", fingerprint, "SharedCertificateDetected", {
        "cert_sha256"    => fingerprint,
        "endpoint_count" => endpoints.size,
        "endpoints"      => endpoints.to_a.sort,
        "source_event_id" => Digest::SHA256.hexdigest(JSON.generate([fingerprint, endpoints.to_a.sort])),
        "source_event_ids" => endpoints.to_a.sort.map { |id| @cert_observations.fetch(id) },
        "detected_at"    => now,
      })
    end
  end

  def evaluate_services
    Xmon::Inventory::Page["ipv4"].each do |page|
      key = "ServiceScan/#{page.id}"
      events = read_stream(SCAN_BUCKET, "ServiceScan", page.id)
      state = {}
      events.each_with_index do |event, index|
        payload = event.fetch("payload")
        payload.fetch("states").each do |port, current|
          next unless %w[open closed filtered].include?(current)
          previous = state[port]
          state[port] = current
          next if index < (@checkpoint[key] || 0) || previous == current
          type = if current == "open"
            "ServicePortOpened"
          elsif previous == "open"
            current == "closed" ? "ServicePortClosed" : "ServicePortUnreachable"
          end
          next unless type
          emit_eval("Address", page.id, type, {
            "ip" => payload["ip"], "port" => Integer(port), "protocol" => "tcp",
            "previous_state" => previous, "state" => current,
            "source_event_id" => event["event_id"], "detected_at" => now
          })
        end
      end
      @checkpoint[key] = events.length
    end
  end

  def evaluate_http_endpoints
    Xmon::Inventory::Page["http"].each do |page|
      key = "HttpScan/#{page.id}"
      events = read_stream(SCAN_BUCKET, "HttpScan", page.id)
      previous = nil
      events.each_with_index do |event, index|
        payload = event.fetch("payload")
        next unless payload["http_status"] == "ok"
        if index >= (@checkpoint[key] || 0)
          emit_header_change("HttpEndpoint", page.id, previous, payload, event)
        end
        previous = payload["http_headers"]
      end
      @checkpoint[key] = events.length
    end
  end

  def emit_header_change(type, id, previous, payload, event)
    return unless previous
    old_headers = version_headers(previous)
    new_headers = version_headers(payload["http_headers"] || {})
    return if old_headers == new_headers
    emit_eval(type, id, "HttpHeadersChanged", {
      "ip" => payload["ip"], "port" => payload["port"], "hostname" => payload["hostname"],
      "previous_headers" => old_headers, "current_headers" => new_headers,
      "source_event_id" => event["event_id"], "detected_at" => now
    }.compact)
  end

  def version_headers(headers)
    headers.each_with_object({}) do |(key, value), result|
      result[key.downcase] = Array(value) if VERSION_HEADERS.include?(key.downcase)
    end
  end

  # ─── Entity Discovery ─────────────────────────────────────────────

  def collect_tls_endpoint_ids
    ids = []

    # Portscan pages (hostname-based TLS)
    Xmon::Inventory::Page["portscan"].each { |p| ids << p.id }

    # IPv4 direct scans (synthetic IDs matching worker handler convention)
    Xmon::Inventory::Page["ipv4"].each do |p|
      p.frontmatter.each_key do |key|
        match = key.match(/\Ap([0-9]+)_status\z/)
        ids << "ipv4-#{p.id}-#{match[1]}" if match
      end
    end

    ids
  end

  # ─── HTTP Helpers ──────────────────────────────────────────────────

  def read_stream(bucket, aggregate_type, aggregate_id)
    events   = []
    from_version = 1

    loop do
      uri = URI("#{@base_url}/v1/projects/#{@project_id}/streams/#{bucket}/#{aggregate_type}/#{aggregate_id}/events?from_version=#{from_version}&limit=500")

      response = http_get(uri)
      break if response.code == "404" && events.empty?

      unless response.is_a?(Net::HTTPSuccess)
        raise "Read stream failed (#{bucket}/#{aggregate_type}/#{aggregate_id}): HTTP #{response.code}"
      end

      data  = JSON.parse(response.body)
      batch = data.fetch("events")
      raise "Invalid stream events response" unless batch.is_a?(Array)
      break if batch.empty?

      events.concat(batch)
      last_version = batch.last.fetch("stream_version")
      raise "Non-advancing stream pagination" if last_version < from_version
      from_version = last_version + 1
      break if batch.length < 500
    end

    if bucket == SCAN_BUCKET && (@checkpoint["#{aggregate_type}/#{aggregate_id}"] || 0) > events.length
      raise "Recon checkpoint is ahead of available scan history"
    end
    events
  end

  def emit_eval(aggregate_type, aggregate_id, event_type, payload)
    key = [event_type, payload.fetch("source_event_id"), payload["port"]]
    stream = [aggregate_type, aggregate_id]
    existing = @existing_eval[stream] ||= read_stream(EVAL_BUCKET, aggregate_type, aggregate_id).map do |event|
      data = event.fetch("payload")
      [event["event_type"], data["source_event_id"], data["port"]]
    end.to_set
    return if existing.include?(key)
    # RFC 4122 UUIDv5, using the URL namespace for project-scoped outcome names.
    namespace = ["6ba7b8119dad11d180b400c04fd430c8"].pack("H*")
    digest = Digest::SHA1.hexdigest(namespace + JSON.generate([@project_id] + stream + key))[0, 32]
    digest[12] = "5"
    digest[16] = ((digest[16].to_i(16) & 3) | 8).to_s(16)
    event_id = [digest[0, 8], digest[8, 4], digest[12, 4], digest[16, 4], digest[20, 12]].join("-")
    uri = URI("#{@base_url}/v1/projects/#{@project_id}/streams/#{EVAL_BUCKET}/#{aggregate_type}/#{aggregate_id}/events:append")

    body = {
      events: [{
        event_id:   event_id,
        event_type: event_type,
        payload:    payload,
        metadata:   { source: "ezrecon-evaluator", layer: "eval", version: "1.0" },
      }],
    }

    response = http_post(uri, body)
    unless response.is_a?(Net::HTTPSuccess)
      raise "Eval append failed (#{event_type}): HTTP #{response.code} — #{response.body}"
    end

    @stats[event_type] = (@stats[event_type] || 0) + 1
    existing << key
  end

  def http_get(uri)
    req = Net::HTTP::Get.new(uri)
    req["X-Caller"] = "ezrecon-evaluator"

    http = Net::HTTP.new(uri.host, uri.port)
    http.open_timeout = 10
    http.read_timeout = 30
    http.use_ssl      = uri.scheme == "https"
    http.request(req)
  end

  def http_post(uri, body)
    req = Net::HTTP::Post.new(uri)
    req["Content-Type"] = "application/json"
    req["X-Caller"]     = "ezrecon-evaluator"
    req.body            = JSON.generate(body)

    http = Net::HTTP.new(uri.host, uri.port)
    http.open_timeout = 5
    http.read_timeout = 10
    http.use_ssl      = uri.scheme == "https"
    http.request(req)
  end

  # ─── Checkpoint Management ─────────────────────────────────────────

  def load_checkpoint
    return {} unless File.exist?(@checkpoint_path)
    data = JSON.parse(File.read(@checkpoint_path))
    raise "Invalid recon checkpoint" unless data.is_a?(Hash) && data.values.all? { |value| value.is_a?(Integer) && value >= 0 }
    data
  end

  def save_checkpoint
    Tempfile.create(["recon-checkpoint", ".json"], File.dirname(@checkpoint_path)) do |file|
      file.write(JSON.pretty_generate(@checkpoint))
      file.flush
      file.fsync
      File.rename(file.path, @checkpoint_path)
    end
  end

  # ─── Utilities ─────────────────────────────────────────────────────

  def safe_days_until(date_str, observed_at)
    (Date.iso8601(date_str.to_s) - Date.iso8601(observed_at.to_s)).to_i
  rescue ArgumentError, TypeError
    warn "Invalid expiry/observation timestamp in recon scan"
    nil
  end

  def now
    Time.now.utc.iso8601(3)
  end
end
