# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "minitest/autorun"
require "socket"
require "postco_mcp_resource"
require "postco_mcp_resource/test_helpers"

ISSUER = PostcoMcpResource::TestHelpers::ISSUER
AUDIENCE = "order-editing-api"
SCOPE = "order_editing.edits:read"

module ServesHttp
  private

  # Answers one request on 127.0.0.1 and returns the server's base URL.
  def serve(status, body)
    server = TCPServer.new("127.0.0.1", 0)
    Thread.new do
      client = server.accept
      while (line = client.gets) && line != "\r\n"; end
      client.write("HTTP/1.1 #{status}\r\ncontent-type: application/json\r\n" \
        "content-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}")
      client.close
      server.close
    end
    "http://127.0.0.1:#{server.addr[1]}"
  end
end
