# frozen_string_literal: true

require_relative "postco_mcp_resource/version"
require_relative "postco_mcp_resource/errors"
require_relative "postco_mcp_resource/claims"
require_relative "postco_mcp_resource/key_set"
require_relative "postco_mcp_resource/verifier"
require_relative "postco_mcp_resource/tenant_guard"
require_relative "postco_mcp_resource/audit"

module PostcoMcpResource
  class Configuration
    attr_accessor :issuer, :audience, :jwks_url, :leeway, :audit_hook

    def initialize
      @leeway = 10
    end
  end

  class << self
    attr_writer :verifier

    def config
      @config ||= Configuration.new
    end

    def configure
      yield(config)
      @verifier = nil
    end

    # One per process, so the key cache is shared across requests.
    def verifier
      @verifier ||= Verifier.new(
        issuer: fetch_setting(:issuer),
        audience: fetch_setting(:audience),
        keys: KeySet.new(fetcher: KeySet.http_fetcher(fetch_setting(:jwks_url))),
        leeway: config.leeway,
      )
    end

    def verify!(token)
      verifier.verify(token)
    end

    def reset!
      @config = nil
      @verifier = nil
    end

    private

    def fetch_setting(name)
      value = config.public_send(name)
      raise ArgumentError, "PostcoMcpResource #{name} is not configured" if value.nil? || value.to_s.empty?

      value
    end
  end
end
