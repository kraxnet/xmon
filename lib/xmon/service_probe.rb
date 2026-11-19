# frozen_string_literal: true

require "ipaddr"
require "nokogiri"
require "open3"

module Xmon
  class ServiceProbe
    COMMON_PORTS = [
      21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445,
      465, 514, 587, 631, 636, 853, 873, 993, 995, 1080, 1433, 1521,
      1883, 2049, 2375, 2376, 3000, 3306, 3389, 4000, 5000, 5001,
      5432, 5671, 5672, 5900, 6379, 6443, 8000, 8008, 8080, 8081,
      8088, 8443, 8883, 8888, 9000, 9090, 9200, 9300, 9443, 10000,
      11211, 15672, 27017
    ].freeze

    def fetch(ip, known_ports = [])
      address = IPAddr.new(ip)
      raise ArgumentError, "Expected a single canonical IPv4 address" unless address.ipv4? && address.to_s == ip
      ports = (COMMON_PORTS + known_ports.map { |port| Integer(port) }).uniq.sort
      raise ArgumentError, "Invalid TCP port" unless ports.all? { |port| (1..65_535).cover?(port) }
      xml, error, status = Open3.capture3(
        "nmap", "-sT", "-Pn", "-n", "-p", ports.join(","),
        "--max-rate", "30", "--max-retries", "1", "--host-timeout", "120s",
        "-oX", "-", ip
      )
      raise "Nmap failed: #{error.strip}" unless status.success?
      parse(xml, ip, ports)
    end

    def parse(xml, ip, ports)
      document = Nokogiri::XML(xml) { |options| options.strict.nonet }
      raise "Incomplete Nmap output" unless document.at_xpath("/nmaprun/runstats/finished")&.[]("exit") == "success"
      host = document.xpath("/nmaprun/host").find { |node| node.at_xpath("address[@addr='#{ip}']") }
      states = ports.to_h { |port| [port.to_s, "unknown"] }
      if host && host["timedout"] != "true"
        host.xpath("ports/port[@protocol='tcp']").each do |node|
          port = node["portid"]
          states[port] = node.at_xpath("state")["state"] if states.key?(port)
        end
        missing = states.select { |_port, state| state == "unknown" }.keys
        groups = host.xpath("ports/extraports")
        if groups.length == 1 && Integer(groups.first["count"]) == missing.length
          missing.each { |port| states[port] = groups.first["state"] }
        end
      end
      states.transform_values! { |state| %w[open closed filtered].include?(state) ? state : "unknown" }
      {states: states, status: states.value?("unknown") ? "partial" : "ok"}
    end
  end
end
