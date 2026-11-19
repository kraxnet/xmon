# frozen_string_literal: true

require "digest"
require "openssl"
require "socket"
require "time"
require "timeout"

module Xmon
  class EndpointProbe
    HEADER_LIMIT = 65_536
    HTTP_TLS_PORTS = [443, 2376, 5001, 6443, 8443, 9443].freeze
    TLS_PORTS = (HTTP_TLS_PORTS + [465, 636, 853, 993, 995, 5671, 8883]).freeze
    HTTP_PORTS = [80, 3000, 4000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090].freeze

    def fetch(host, name = nil, port = 443, tls: true)
      socket = Socket.tcp(host, port, connect_timeout: 5)
      connection = socket
      result = {status: :ok}
      if tls
        connection = OpenSSL::SSL::SSLSocket.new(socket, OpenSSL::SSL::SSLContext.new)
        connection.hostname = name if name
        connection.sync_close = true
        Timeout.timeout(10) { connection.connect }
        result.merge!(certificate(connection.peer_cert))
      end
      if !tls || HTTP_TLS_PORTS.include?(port)
        begin
          authority = name || (host.include?(":") ? "[#{host}]" : host)
          authority += ":#{port}" unless [80, 443].include?(port)
          raise ArgumentError, "Invalid HTTP authority" if authority.match?(/[\r\n]/)
          result.merge!(Timeout.timeout(10) { response_headers(connection, authority) })
        rescue Timeout::Error, IOError, SystemCallError, OpenSSL::SSL::SSLError => e
          result[:http_status] = e.is_a?(Timeout::Error) ? "timeout" : "read_error"
        end
      end
      result
    rescue Errno::ECONNREFUSED
      {status: :refused}
    rescue Errno::EHOSTUNREACH, Errno::ENETUNREACH
      {status: :unreachable}
    rescue Timeout::Error, Errno::ETIMEDOUT
      {status: :timeout}
    rescue OpenSSL::SSL::SSLError
      {status: :ssl_error}
    rescue Errno::ECONNRESET, Errno::EPIPE
      {status: :reset}
    ensure
      connection.close if connection && !connection.closed?
      socket.close if socket && !socket.closed?
    end

    private

    def certificate(cert)
      {
        cert_sha256: Digest::SHA256.hexdigest(cert.to_der),
        cert_sn: cert.serial.to_s(16),
        cert_not_after: cert.not_after.utc.iso8601,
        cert_not_before: cert.not_before.utc.iso8601,
        issuer: cert.issuer.to_s,
        name: cert.subject.to_a.find { |entry| entry[0] == "CN" }&.dig(1),
        altnames: cert.extensions.select { |entry| entry.oid == "subjectAltName" }
          .flat_map { |entry| entry.value.split(/,\s*/) }
          .grep(/\ADNS:/).map { |entry| entry.delete_prefix("DNS:") }
      }
    end

    def response_headers(connection, authority)
      connection.write("HEAD / HTTP/1.1\r\nHost: #{authority}\r\nConnection: close\r\n\r\n")
      header = +""
      until header.include?("\r\n\r\n")
        raise IOError, "HTTP headers exceed limit" if header.bytesize >= HEADER_LIMIT
        header << connection.readpartial([1024, HEADER_LIMIT - header.bytesize].min)
      end
      lines = header.split("\r\n\r\n", 2).first.split("\r\n")
      status = lines.shift.match(/\AHTTP\/1\.[01] ([0-9]{3})(?: |\z)/)
      raise IOError, "Invalid HTTP response" unless status
      headers = {}
      lines.each do |line|
        key, value = line.split(":", 2)
        raise IOError, "Invalid HTTP header" unless value && key.match?(/\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/)
        key = key.downcase
        (headers[key] ||= []) << ((key == "set-cookie") ? "[redacted]" : value.strip.force_encoding(Encoding::UTF_8).scrub)
      end
      {http_status: "ok", status_code: status[1].to_i, headers: headers}
    end
  end
end
