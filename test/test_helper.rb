# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "minitest/autorun"
require "postco_mcp_resource"
require "postco_mcp_resource/test_helpers"

ISSUER = "https://tapir.example"
AUDIENCE = "order-editing-api"

module ConfiguredGem
  def before_setup
    super
    PostcoMcpResource.reset!
    PostcoMcpResource.configure do |config|
      config.issuer = ISSUER
      config.audience = AUDIENCE
      config.jwks_url = "https://tapir.example/oauth/jwks"
    end
  end

  def after_teardown
    PostcoMcpResource.reset!
    super
  end
end
