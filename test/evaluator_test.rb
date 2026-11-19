# frozen_string_literal: true

require_relative "test_helper"

class EvaluatorTest < ReconTest
  def setup
    super
    @streams = {}
    @checkpoint = File.join(@directory, "checkpoint.json")
  end

  def evaluator(replay: false)
    MemoryEvaluator.new(@streams, checkpoint_path: @checkpoint, replay: replay)
  end

  def raw(type, id, payloads)
    @streams["recon-scan/#{type}/#{id}"] = payloads.each_with_index.map do |payload, index|
      {"event_id" => "#{id}-#{index}", "stream_version" => index + 1,
       "occurred_at" => "2026-01-01T00:00:00Z", "payload" => payload}
    end
  end

  def outcomes
    @streams.select { |key, _events| key.start_with?("recon-eval/") }.values.flatten
  end

  def test_pagination_past_500_and_replay_are_duplicate_free
    page("domain", "domain", "name" => "example.test")
    raw("DomainScan", "domain", Array.new(500) { {"nameservers" => ["ns1.example"]} } + [{"nameservers" => ["ns2.example"]}])
    result = evaluator
    result.run
    assert_equal 1, outcomes.length
    assert result.requests.any? { |uri| uri.query.include?("from_version=501") }
    evaluator.run
    evaluator(replay: true).run
    assert_equal 1, outcomes.length
    assert_equal 501, JSON.parse(File.read(@checkpoint))["DomainScan/domain"]
  end

  def test_expiry_is_evaluated_at_observation_time_and_failed_rdap_is_not_current
    page("domain", "domain", "name" => "example.test")
    raw("DomainScan", "domain", [
      {"expires" => "2026-01-10", "scanned_at" => "2026-01-01T00:00:00Z"},
      {"expires" => "2026-01-10", "scanned_at" => "2026-01-12T00:00:00Z"},
      {"expires" => "2000-01-01", "rdap_query_status" => "request_error"}
    ])
    evaluator.run
    assert_equal %w[DomainExpiringSoon DomainExpired], outcomes.map { |event| event["event_type"] }
    assert_equal [9, -2], outcomes.map { |event| event["payload"]["days_remaining"] }
  end

  def test_fingerprints_detect_reused_serial_rotation_and_only_current_sharing
    %w[a b c d].each { |id| page("portscan", id) }
    raw("TlsScan", "a", [tls("a" * 64), tls("b" * 64)])
    raw("TlsScan", "b", [tls("b" * 64), tls("b" * 64).merge("tls_status" => "refused")])
    raw("TlsScan", "c", [tls("b" * 64)])
    raw("TlsScan", "d", [tls("d" * 64)])
    evaluator.run
    changes = outcomes.select { |event| event["event_type"] == "CertificateChanged" }
    assert_equal 1, changes.length
    assert_equal "b" * 64, changes.first["payload"]["new_cert_sha256"]
    shared = outcomes.select { |event| event["event_type"] == "SharedCertificateDetected" }
    assert_equal 1, shared.length
    assert_equal %w[a c], shared.first["payload"]["endpoints"]
    evaluator.run
    evaluator(replay: true).run
    assert_equal 1, outcomes.count { |event| event["event_type"] == "SharedCertificateDetected" }
    raw("TlsScan", "a", [tls("a" * 64), tls("b" * 64), tls("b" * 64)])
    raw("TlsScan", "c", [tls("b" * 64), tls("b" * 64)])
    evaluator.run
    evaluator(replay: true).run
    assert_equal 1, outcomes.count { |event| event["event_type"] == "SharedCertificateDetected" }
  end

  def test_dns_failure_does_not_remove_addresses_and_recovery_addition_is_reported
    page("hostname", "host")
    raw("HostnameScan", "host", [
      {"dns_status" => "ok", "addresses" => ["192.0.2.1"]},
      {"dns_status" => "dns_error", "addresses" => []},
      {"dns_status" => "nxdomain", "addresses" => []},
      {"dns_status" => "ok", "addresses" => ["192.0.2.2"]}
    ])
    evaluator.run
    assert_equal 2, outcomes.count { |event| event["event_type"] == "HostnameAddressChanged" }
    assert_equal 1, outcomes.count { |event| event["event_type"] == "HostnameRecovered" }
    assert_equal 1, outcomes.count { |event| event["event_type"] == "HostnameBecameUnreachable" }
  end

  def test_first_hash_does_not_treat_legacy_issuer_format_as_certificate_rotation
    page("portscan", "tls")
    raw("TlsScan", "tls", [
      tls(nil).merge("cert_issuer" => "Example CA"),
      tls("a" * 64).merge("cert_issuer" => "/O=Example CA/CN=Issuer"),
      tls("b" * 64).merge("cert_issuer" => "/O=Example CA/CN=Issuer")
    ])
    evaluator.run
    changed = outcomes.select { |event| event["event_type"] == "CertificateChanged" }
    assert_equal 1, changed.length
    assert_equal "tls-2", changed.first["payload"]["source_event_id"]
  end

  def test_open_closed_filtered_and_unknown_services_are_distinguished
    page("ipv4", "ip", "ip" => "192.0.2.1")
    raw("ServiceScan", "ip", [
      {"states" => {"3306" => "open", "8081" => "closed"}},
      {"states" => {"3306" => "filtered", "8081" => "open"}},
      {"states" => {"3306" => "unknown", "8081" => "closed"}}
    ])
    evaluator.run
    assert_equal %w[ServicePortOpened ServicePortUnreachable ServicePortOpened ServicePortClosed],
      outcomes.map { |event| event["event_type"] }
    assert_equal [3306, 3306, 8081, 8081], outcomes.map { |event| event["payload"]["port"] }
    evaluator(replay: true).run
    assert_equal 4, outcomes.length
  end

  def test_http_version_changes_ignore_volatile_headers_and_failed_probes
    page("http", "web")
    raw("HttpScan", "web", [
      {"http_status" => "ok", "http_headers" => {"Server" => "Example/1", "date" => ["yesterday"]}},
      {"http_status" => "ok", "http_headers" => {"server" => ["Example/1"], "date" => ["today"]}},
      {"http_status" => "timeout", "http_headers" => {}},
      {"http_status" => "ok", "http_headers" => {"server" => ["Example/2"]}}
    ])
    evaluator.run
    assert_equal ["HttpHeadersChanged"], outcomes.map { |event| event["event_type"] }
    assert_equal({"server" => ["Example/2"]}, outcomes.first["payload"]["current_headers"])
  end

  def test_lost_append_acknowledgement_is_safe_to_retry_without_checkpoint
    page("domain", "domain")
    raw("DomainScan", "domain", [{"nameservers" => ["a"]}, {"nameservers" => ["b"]}])
    result = evaluator
    result.lose_ack = true
    assert_raises(IOError) { result.run }
    refute File.exist?(@checkpoint)
    assert_equal 1, outcomes.length
    evaluator.run
    assert_equal 1, outcomes.length
    assert_equal 2, JSON.parse(File.read(@checkpoint))["DomainScan/domain"]
  end

  def test_corrupt_checkpoint_is_an_explicit_failure
    File.write(@checkpoint, "{broken")
    assert_raises(JSON::ParserError) { evaluator }
    File.write(@checkpoint, '{"DomainScan/domain":-1}')
    assert_raises(RuntimeError) { evaluator }
  end

  def test_checkpoint_ahead_of_missing_history_does_not_silently_reset
    page("domain", "domain")
    File.write(@checkpoint, '{"DomainScan/domain":2}')
    assert_raises(RuntimeError) { evaluator.run }
    assert_equal 2, JSON.parse(File.read(@checkpoint))["DomainScan/domain"]
  end

  def test_later_page_failure_preserves_checkpoint_and_no_partial_scan_is_evaluated
    page("domain", "domain")
    raw("DomainScan", "domain", Array.new(500) { {"nameservers" => ["a"]} })
    result = evaluator
    get = result.method(:http_get)
    failure = Net::HTTPNotFound.new("1.1", "404", "")
    result.stub(:http_get, ->(uri) { uri.query.include?("from_version=501") ? failure : get.call(uri) }) do
      assert_raises(RuntimeError) { result.run }
    end
    assert_empty outcomes
    refute File.exist?(@checkpoint)
  end

  def tls(fingerprint)
    {"tls_status" => "ok", "cert_serial" => "same-serial", "cert_issuer" => "same-issuer",
     "cert_sha256" => fingerprint, "port" => 443}
  end
end
