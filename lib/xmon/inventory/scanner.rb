require "fileutils"
require "cuid2"
require "httparty"
require "dnsruby"
require "openssl"
require "timeout"
require "ipaddr"
require "date"
require "json"
require "uri"
require_relative "../endpoint_probe"
require_relative "../service_probe"

module Xmon
  module Inventory
    class Scanner
      attr_reader :observations

      def initialize(inventory_dir: ENV.fetch("EZRECON_INVENTORY_DIR", Dir.pwd))
        @inventory_dir = inventory_dir
        @observations = Hash.new { |hash, key| hash[key] = [] }
      end

      def fetch_ssl(host, name = nil, port = 443)
        EndpointProbe.new.fetch(host, name, port)
      end

      def ptr_records
        resolver = Dnsruby::Resolver.new(query_timeout: 10, packet_timeout: 3, retry_times: 1)
        pages("ipv4").each do |page|
          puts "PTR #{page["ip"]}"
          begin
            names = resolver.query(page["ip"], "PTR").answer.map { |a| a.rdata.to_s }
            names = names.first if names.size == 1
            page.update(ptr: names).save unless names.empty?
          rescue Dnsruby::NXDomain, Dnsruby::ServFail, Dnsruby::Refused
            puts "  no PTR"
          end
        end
      end

      def asns
        pages("ip_range").each do |page|
          print "ASN #{page["cidr"]}"
          begin
            response = HTTParty.get("https://rdap.db.ripe.net/ip/#{page["cidr"].split("/").first}", timeout: 10)
            data = JSON.parse(response.body, symbolize_names: true)
            asn_str = data.dig(:name) || "unknown"
            page.update("netname" => asn_str).save
            puts " => #{asn_str}"
          rescue => e
            puts " error: #{e.message}"
          end
        end

        Page["ip_range"].group_by { |page| page.frontmatter["asn"] }.each do |asn, pages|
          next unless asn
          FileUtils.mkdir_p("#{Page.output_dir}/asns")
          Page.new(asn, "#{Page.output_dir}/asns").update("asn" => asn, "ranges" => pages.map { |page| page["cidr"] }).save
        end
      end

      def hostnames
        resolver = Dnsruby::Resolver.new(query_timeout: 10, packet_timeout: 3, retry_times: 1)
        pages("hostname").each do |page|
          puts "DNS #{page["hostname"]}"
          previous_addresses = [page["address"]].flatten.compact
          begin
            addresses = %w[A AAAA].flat_map do |type|
              resolver.query(page["hostname"], type).answer
                .select { |answer| answer.respond_to?(:address) }
                .map { |answer| answer.address.to_s }
            end.uniq.sort
            page.update(address: addresses, status: addresses.empty? ? :no_records : :ok)
          rescue Dnsruby::NXDomain
            puts "  NXDOMAIN"
            page.update(address: [], status: :nxdomain)
          rescue Dnsruby::ResolvError, Timeout::Error => e
            puts "  #{e.class}"
            page.update(address: nil, status: :dns_error)
          end
          page.update(dns_scanned_at: Time.now.utc.iso8601(3)).save
          observations[:hostname] << page
          @umrath&.hostname_resolved(page, previous_addresses: previous_addresses)
        end
      end

      def domains
        resolver = Dnsruby::Resolver.new(query_timeout: 10, packet_timeout: 3, retry_times: 1)
        pages("domain").each do |domain|
          puts "NS #{domain["name"]}"
          begin
            nameservers = resolver.query(domain["name"], "NS").answer
              .select { |answer| answer.type.to_s == "NS" }
              .map { |answer| answer.nsdname.to_s.chomp(".") }.uniq.sort
            domain.update(nameservers: nameservers, dns_status: :ok)
          rescue Dnsruby::NXDomain
            domain.update(nameservers: [], dns_status: :nxdomain)
          rescue Dnsruby::ResolvError, Timeout::Error => e
            puts "  #{e.class}"
            domain.update(nameservers: nil, dns_status: :dns_error)
          end
          puts "RDAP #{domain["name"]}"
          domain.update(registrant: nil, registrar: nil, expires: nil, status: nil)
          begin
            root = domain["name"].end_with?(".cz") ? "https://rdap.nic.cz" : "https://rdap.org"
            response = HTTParty.get("#{root}/domain/#{URI.encode_www_form_component(domain["name"])}", timeout: 10, limit: 5)
            if response.code == 200
              data = JSON.parse(response.body)
              raise TypeError, "Not an RDAP domain response" unless data.is_a?(Hash) && data["objectClassName"] == "domain"
              entities = Array(data["entities"])
              domain.update(
                registrant: entities.find { |entry| Array(entry["roles"]).include?("registrant") }&.dig("handle"),
                registrar: entities.find { |entry| Array(entry["roles"]).include?("registrar") }&.dig("handle"),
                expires: Array(data["events"]).find { |entry| entry["eventAction"] == "expiration" }&.dig("eventDate"),
                status: Array(data["status"]).sort.join("_"),
                rdap_query_status: :ok
              )
            else
              domain.update(rdap_query_status: "http_#{response.code}")
            end
          rescue JSON::ParserError, TypeError => e
            warn "RDAP #{domain["name"]}: #{e.class}"
            domain.update(rdap_query_status: :invalid_data)
          rescue Timeout::Error, SocketError, SystemCallError, OpenSSL::SSL::SSLError => e
            warn "RDAP #{domain["name"]}: #{e.class}"
            domain.update(rdap_query_status: :request_error)
          end
          domain.update(domain_scanned_at: Time.now.utc.iso8601(3)).save
          observations[:domain] << domain
          @umrath&.domain_scanned(domain)
        end
      end

      def update_page_ssl(page, ssl, prefix = "")
        %i[status cert_sha256 cert_sn cert_not_after cert_not_before issuer name status_code altnames headers http_status].each do |key|
          page.update("#{prefix}#{key}" => ssl[key])
        end
        page.update(
          "#{prefix}server" => ssl.dig(:headers, "server")&.join(", "),
          "#{prefix}location" => ssl.dig(:headers, "location")&.first,
          "#{prefix}scanned_at" => Time.now.utc.iso8601(3)
        )
      end

      def ipv4_certificates
        pages("ipv4").each do |page|
          tls_ports(page).each do |port|
            puts "SSL #{page["ip"]}:#{port}"
            update_page_ssl(page, fetch_ssl(page["ip"], nil, port), "p#{port}_")
            page.save
            observations[:tls] << [page, "p#{port}_", "ipv4-#{page.id}-#{port}", port]
          end
          @umrath&.address_scanned(page, previous_ptr: nil)
        end
      end

      def hostname_certificates
        FileUtils.mkdir_p("#{Page.output_dir}/portscans")
        addresses = pages("ipv4").to_h { |page| [page["ip"], page] }
        pages("hostname").each do |page|
          puts "SSL #{page["hostname"]} #{[page["address"]].flatten.join(",")}"
          [page["address"]].flatten.compact.each do |ip|
            ports = addresses[ip] ? tls_ports(addresses[ip]) : [443]
            ports.each do |port|
              ps = Page.find { |p| p["_type"] == "portscan" && p["ip"] == ip && p["port"] == port && p["hostname"] == page["hostname"] }
              ps ||= Page.new(Cuid2.generate, "#{Page.output_dir}/portscans").update("_type" => "portscan", "ip" => ip, "port" => port, "hostname" => page["hostname"])
              update_page_ssl(ps, fetch_ssl(ip, page["hostname"], port))
              ps.save
              observations[:tls] << [ps, "", ps.id, port]
              @umrath&.certificate_discovered(ps)
            end
          end
        end
      end

      def services
        probe = ServiceProbe.new
        pages("ipv4").each do |page|
          known = Array(page["known_tcp_ports"]) + (page["tcp_states"] || {}).select { |_port, state| state == "open" }.keys
          result = probe.fetch(page["ip"], known)
          known |= result[:states].select { |_port, state| state == "open" }.keys
          page.update(
            tcp_states: result[:states], known_tcp_ports: known.map { |port| Integer(port) }.uniq.sort,
            service_status: result[:status], services_scanned_at: Time.now.utc.iso8601(3)
          ).save
          observations[:services] << page
        end
      end

      def http_headers
        FileUtils.mkdir_p("#{Page.output_dir}/http")
        pages("ipv4").each do |address|
          (address["tcp_states"] || {}).each do |port, state|
            next unless state == "open" && EndpointProbe::HTTP_PORTS.include?(port.to_i)
            page = Page.new("ipv4-#{address.id}-#{port}", "#{Page.output_dir}/http")
              .update("_type" => "http", "ip" => address["ip"], "port" => port.to_i)
            update_page_ssl(page, EndpointProbe.new.fetch(address["ip"], nil, port.to_i, tls: false))
            page.save
            observations[:http] << page
          end
        end
      end

      def self.run(inventory_dir: ENV.fetch("EZRECON_INVENTORY_DIR", Dir.pwd))
        scanner = new(inventory_dir: inventory_dir)

        # Initialize Umrath adapter if configured
        if ENV["UMRATH_URL"]
          require_relative "../umrath_adapter"
          scanner.instance_variable_set(:@umrath, XmonUmrath::Adapter.new(
            base_url: ENV["UMRATH_URL"],
            project_id: ENV.fetch("UMRATH_PROJECT_ID", "ezop")
          ))
          puts "  ✓ Umrath adapter (#{ENV["UMRATH_URL"]})"
        end

        scanner.domains
        scanner.asns
        scanner.hostnames
        scanner.ptr_records
        scanner.ipv4_certificates
        scanner.hostname_certificates

        if scanner.instance_variable_get(:@umrath)
          stats = scanner.instance_variable_get(:@umrath).stats
          puts "\nUmrath: #{stats[:forwarded]} events forwarded, #{stats[:errors]} errors"
        end
      end

      private

      def tls_ports(page)
        states = page["tcp_states"]
        open_ports = (states || {}).select { |port, state| state == "open" && EndpointProbe::TLS_PORTS.include?(port.to_i) }.keys.map(&:to_i)
        previous_ports = page.frontmatter.keys.map { |key| key.match(/\Ap([0-9]+)_cert_sha256\z/)&.[](1)&.to_i }.compact
        ([443] + open_ports + previous_ports).uniq
      end

      def pages(type)
        file, field = {
          "domain" => ["domains.yml", "name"], "hostname" => ["hostnames.yml", "hostname"],
          "ip_range" => ["ip_ranges.yml", "cidr"], "ipv4" => ["ip_ranges.yml", "cidr"]
        }.fetch(type)
        entries = YAML.safe_load(File.read(File.join(@inventory_dir, file)), permitted_classes: [Date, Time], aliases: false)
        raise "Inventory must contain a list: #{file}" unless entries.is_a?(Array)
        if type == "ipv4"
          ranges = entries.map { |entry| IPAddr.new(entry.fetch("cidr")) }
          return Page[type].select { |page| ranges.any? { |range| range.include?(IPAddr.new(page["ip"])) } }
        end
        entries.map do |entry|
          page = Page[type].find { |candidate| candidate.id == entry.fetch("id") && candidate[field] == entry.fetch(field) }
          raise "Inventory page missing or stale; run generate first (#{type}/#{entry["id"]})" unless page
          page
        end
      end
    end
  end
end
