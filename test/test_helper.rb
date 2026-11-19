# frozen_string_literal: true

gem "minitest", "~> 5.0"
require "minitest/autorun"
require "minitest/mock"
require "tmpdir"
require "xmon"
require "xmon/umrath_evaluator"
require "xmon/umrath_worker_handlers"

class ReconTest < Minitest::Test
  def setup
    @directory = Dir.mktmpdir("xmon-test-")
    Xmon::Inventory::Page.output_dir = @directory
  end

  def teardown
    FileUtils.remove_entry(@directory)
    Xmon::Inventory::Page.reload
  end

  def page(type, id, fields = {})
    directory = File.join(@directory, type)
    FileUtils.mkdir_p(directory)
    result = Xmon::Inventory::Page.new(id, directory).update(fields.merge("_type" => type))
    result.save
    Xmon::Inventory::Page.reload
    result
  end
end

class MemoryEvaluator < EzreconEvaluator
  attr_accessor :lose_ack
  attr_reader :requests

  def initialize(streams, **options)
    @streams = streams
    @requests = []
    super(base_url: "http://offline.invalid", project_id: "test", **options)
  end

  private

  def http_get(uri)
    @requests << uri
    path = uri.path.split("/streams/", 2).last.delete_suffix("/events")
    query = URI.decode_www_form(uri.query).to_h
    raise "Unsupported pagination" unless query.keys.sort == %w[from_version limit]
    stream = @streams[path]
    result = stream&.select { |event| event["stream_version"] >= Integer(query.fetch("from_version")) }&.first(500)
    response(stream ? 200 : 404, "events" => result || [])
  end

  def http_post(uri, body)
    path = uri.path.split("/streams/", 2).last.delete_suffix("/events:append")
    stream = (@streams[path] ||= [])
    body.fetch(:events).each do |event|
      stream << JSON.parse(JSON.generate(event)).merge("stream_version" => stream.length + 1)
    end
    if lose_ack
      self.lose_ack = false
      raise IOError, "Lost acknowledgement"
    end
    response(200, {})
  end

  def response(code, body)
    result = Net::HTTPResponse::CODE_TO_OBJ.fetch(code.to_s).new("1.1", code.to_s, "")
    result.body = JSON.generate(body)
    result.instance_variable_set(:@read, true)
    result
  end
end
