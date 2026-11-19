# frozen_string_literal: true

require_relative "test_helper"

class ScannerTest < ReconTest
  def inventory(file, entries)
    File.write(File.join(@directory, file), entries.to_yaml)
  end

  def test_dns_recovery_empty_answers_and_errors_never_reuse_old_addresses
    inventory("hostnames.yml", [{"id" => "host", "hostname" => "service.example"}])
    page("hostname", "host", "hostname" => "service.example", "status" => :nxdomain, "address" => ["192.0.2.99"])
    stale = page("hostname", "removed", "hostname" => "removed.example", "address" => ["192.0.2.9"])
    answers = {"A" => [Dnsruby::RR.create("service.example. 60 IN A 192.0.2.1")], "AAAA" => []}
    failed = false
    resolver = Object.new
    resolver.define_singleton_method(:query) do |name, type|
      raise Dnsruby::ServFail if failed
      raise "Out of inventory" unless name == "service.example"
      Struct.new(:answer).new(answers.fetch(type))
    end
    scanner = Xmon::Inventory::Scanner.new(inventory_dir: @directory)
    Dnsruby::Resolver.stub(:new, resolver) { scanner.hostnames }
    result = scanner.observations[:hostname].last
    assert_equal :ok, result["status"]
    assert_equal ["192.0.2.1"], result["address"]
    assert_equal ["192.0.2.9"], stale["address"]
    answers["A"] = []
    Dnsruby::Resolver.stub(:new, resolver) { scanner.hostnames }
    assert_empty result["address"]
    assert_equal :no_records, result["status"]
    failed = true
    Dnsruby::Resolver.stub(:new, resolver) { scanner.hostnames }
    assert_nil result["address"]
    assert_equal :dns_error, result["status"]
  end

  def test_rdap_handles_non_cz_domains_roles_and_missing_optional_entities
    inventory("domains.yml", [{"id" => "domain", "name" => "example.com"}])
    page("domain", "domain", "name" => "example.com", "expires" => "2000-01-01")
    resolver = Object.new
    resolver.define_singleton_method(:query) { |*| Struct.new(:answer).new([]) }
    data = {"objectClassName" => "domain", "entities" => [{"roles" => ["billing", "registrar"], "handle" => "REG"}],
            "events" => [{"eventAction" => "expiration", "eventDate" => "2027-01-01T00:00:00Z"}]}
    get = lambda do |url, **options|
      assert_equal "https://rdap.org/domain/example.com", url
      assert_equal 10, options[:timeout]
      Struct.new(:code, :body).new(200, JSON.generate(data))
    end
    scanner = Xmon::Inventory::Scanner.new(inventory_dir: @directory)
    Dnsruby::Resolver.stub(:new, resolver) do
      HTTParty.stub(:get, get) { scanner.domains }
      result = scanner.observations[:domain].last
      assert_equal "REG", result["registrar"]
      assert_nil result["registrant"]
      assert_equal :ok, result["rdap_query_status"]
      HTTParty.stub(:get, Struct.new(:code, :body).new(503, "")) { scanner.domains }
      assert_nil result["expires"]
      assert_equal "http_503", result["rdap_query_status"]
    end
  end

  def test_services_stay_within_current_ranges_and_keep_previously_open_ports
    inventory("ip_ranges.yml", [{"id" => "range", "cidr" => "192.0.2.0/30"}])
    page("ipv4", "current", "ip" => "192.0.2.1", "tcp_states" => {"60000" => "open"})
    page("ipv4", "removed", "ip" => "198.51.100.1")
    probe = Object.new
    calls = []
    probe.define_singleton_method(:fetch) do |ip, known|
      calls << [ip, known]
      {states: {"60000" => "closed", "8081" => "open"}, status: "ok"}
    end

    scanner = Xmon::Inventory::Scanner.new(inventory_dir: @directory)
    Xmon::ServiceProbe.stub(:new, probe) { scanner.services }
    assert_equal [["192.0.2.1", ["60000"]]], calls
    assert_equal [8081, 60_000], scanner.observations[:services].first["known_tcp_ports"]
  end

  def test_inventory_generation_ignores_removed_ranges_and_deduplicates_overlaps
    inventory("ip_ranges.yml", [
      {"id" => "first", "cidr" => "192.0.2.0/31"},
      {"id" => "overlap", "cidr" => "192.0.2.1/32"}
    ])
    page("ip_range", "removed", "cidr" => "198.51.100.0/30")
    generator = Xmon::Inventory::Generator.new(inventory_dir: @directory)
    generator.ranges
    Xmon::Inventory::Page.reload
    assert_equal %w[192.0.2.0 192.0.2.1], Xmon::Inventory::Page["ipv4"].map { |item| item["ip"] }.sort
    ids = Xmon::Inventory::Page["ipv4"].map(&:id).sort
    generator.ranges
    Xmon::Inventory::Page.reload
    assert_equal ids, Xmon::Inventory::Page["ipv4"].map(&:id).sort
  end

  def test_failed_probe_clears_stale_certificate_and_header_fields
    result = page("portscan", "tls", "cert_sha256" => "old", "cert_not_after" => "2027-01-01",
      "headers" => {"server" => ["Old/1"]}, "location" => "/old")
    Xmon::Inventory::Scanner.new.update_page_ssl(result, {status: :refused})
    assert_nil result["cert_sha256"]
    assert_nil result["headers"]
    assert_nil result["location"]
    assert_equal :refused, result["status"]
  end

  def test_sni_and_direct_tls_cover_open_high_ports_and_recheck_previous_certificates
    inventory("ip_ranges.yml", [{"id" => "range", "cidr" => "192.0.2.0/30"}])
    inventory("hostnames.yml", [{"id" => "host", "hostname" => "service.example"}])
    page("ipv4", "ip", "ip" => "192.0.2.1", "tcp_states" => {"8443" => "open", "9443" => "closed"},
      "p9443_cert_sha256" => "previous")
    page("hostname", "host", "hostname" => "service.example", "address" => ["192.0.2.1"])
    scanner = Xmon::Inventory::Scanner.new(inventory_dir: @directory)
    calls = []
    scanner.stub(:fetch_ssl, ->(*args) {
                               calls << args
                               {status: :refused}
                             }) do
      scanner.ipv4_certificates
      scanner.hostname_certificates
    end
    assert_equal [443, 8443, 9443], calls.select { |args| args[1].nil? }.map(&:last).sort
    assert_equal [443, 8443, 9443], calls.select { |args| args[1] == "service.example" }.map(&:last).sort
  end

  def test_emitters_only_publish_current_observations_including_new_tls_pages
    page("portscan", "stale", "ip" => "192.0.2.9", "status" => :ok)
    current = page("portscan", "new", "ip" => "192.0.2.1", "cert_sha256" => "fresh",
      "status" => :ok, "headers" => {"server" => ["Example/2"]}, "scanned_at" => "2026-01-01T00:00:00Z")
    scanner = Struct.new(:observations).new({tls: [[current, "", "new", 443]]})
    appended = []
    EzreconWorkerHandlers.stub(:append_event, ->(*args) { appended << args }) do
      assert_equal 1, EzreconWorkerHandlers.send(:emit_tls_results, scanner)
    end
    assert_equal "new", appended.first[2]
    assert_equal "fresh", appended.first.last["cert_sha256"]
    assert_equal current["headers"], appended.first.last["http_headers"]
  end
end
