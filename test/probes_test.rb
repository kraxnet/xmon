# frozen_string_literal: true

require_relative "test_helper"
require "stringio"

class ProbesTest < ReconTest
  def test_certificate_identity_is_der_sha256_not_reused_serial
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 7
    cert.subject = OpenSSL::X509::Name.parse("/CN=one.example/O=Example")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.utc(2026, 1, 1)
    cert.not_after = Time.utc(2027, 1, 1)
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    probe = Xmon::EndpointProbe.new
    first = probe.send(:certificate, cert)
    cert.subject = OpenSSL::X509::Name.parse("/CN=two.example/O=Example")
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    second = probe.send(:certificate, cert)
    assert_equal first[:cert_sn], second[:cert_sn]
    refute_equal first[:cert_sha256], second[:cert_sha256]
    assert_equal Digest::SHA256.hexdigest(cert.to_der), second[:cert_sha256]
  end

  def test_headers_are_case_insensitive_multivalued_redacted_and_body_not_requested
    socket = StringIO.new
    socket.define_singleton_method(:readpartial) do |_size|
      "HTTP/1.1 200 OK\r\nserver: Example/2\r\nX-Powered-By: App/3\r\nX-Test: one\r\nX-Test: two\r\nSet-Cookie: session=private\r\n\r\n"
    end
    result = Xmon::EndpointProbe.new.send(:response_headers, socket, "service.example:8080")
    assert_equal ["Example/2"], result[:headers]["server"]
    assert_equal ["one", "two"], result[:headers]["x-test"]
    assert_equal ["[redacted]"], result[:headers]["set-cookie"]
    assert_match(/\AHEAD \/ HTTP\/1.1\r\nHost: service.example:8080\r\n/, socket.string)
  end

  def test_header_read_is_bounded
    socket = StringIO.new
    socket.define_singleton_method(:readpartial) { |size| "x" * size }
    assert_raises(IOError) { Xmon::EndpointProbe.new.send(:response_headers, socket, "service.example") }
  end

  def test_tls_certificate_survives_http_failure_and_sockets_close
    socket = StringIO.new
    ssl = StringIO.new
    ssl.define_singleton_method(:hostname=) { |_name| }
    ssl.define_singleton_method(:sync_close=) { |_value| }
    ssl.define_singleton_method(:connect) {}
    ssl.define_singleton_method(:peer_cert) { :certificate }
    probe = Xmon::EndpointProbe.new
    Socket.stub(:tcp, socket) do
      OpenSSL::SSL::SSLSocket.stub(:new, ssl) do
        probe.stub(:certificate, {cert_sha256: "fingerprint"}) do
          probe.stub(:response_headers, ->(*) { raise Timeout::Error }) do
            result = probe.fetch("192.0.2.1", "service.example")
            assert_equal :ok, result[:status]
            assert_equal "fingerprint", result[:cert_sha256]
            assert_equal "timeout", result[:http_status]
          end
        end
      end
    end
    assert socket.closed?
    assert ssl.closed?
  end

  def test_service_profile_keeps_high_known_ports_without_service_detection_or_shell
    args = nil
    runner = lambda do |*arguments|
      args = arguments
      [nmap_xml, "", Struct.new(:success?).new(true)]
    end
    Open3.stub(:capture3, runner) do
      result = Xmon::ServiceProbe.new.fetch("192.0.2.1", [60_000])
      assert_equal "open", result[:states]["8081"]
      assert_equal "closed", result[:states]["60000"]
      ports = args[args.index("-p") + 1].split(",").map(&:to_i)
      assert_empty [1883, 3000, 3306, 4000, 8080, 8081, 8443, 8883, 60_000] - ports
      refute_includes args, "-sV"
      assert_includes args, "-sT"
    end
  end

  def test_ambiguous_or_timed_out_nmap_output_is_not_closed
    probe = Xmon::ServiceProbe.new
    result = probe.parse(nmap_xml(groups: '<extraports state="closed" count="1"/><extraports state="filtered" count="1"/>'), "192.0.2.1", [22, 80, 8081])
    assert_equal "unknown", result[:states]["22"]
    assert_equal "partial", result[:status]
    result = probe.parse(nmap_xml(timedout: true), "192.0.2.1", [8081])
    assert_equal "unknown", result[:states]["8081"]
    assert_raises(RuntimeError) { probe.parse("<nmaprun/>", "192.0.2.1", [80]) }
    assert_raises(ArgumentError) { probe.fetch("192.0.2.0/24") }
  end

  def nmap_xml(groups: nil, timedout: false)
    count = Xmon::ServiceProbe::COMMON_PORTS.length
    <<~XML
      <nmaprun><host timedout="#{timedout}"><address addr="192.0.2.1"/>
      <ports><port protocol="tcp" portid="8081"><state state="open"/></port>
      #{groups || %(<extraports state="closed" count="#{count}"/>)}
      </ports></host><runstats><finished exit="success"/></runstats></nmaprun>
    XML
  end
end
