# frozen_string_literal: true

require "openssl"
require "securerandom"
require "jwt"
require "postco_mcp_resource"

module PostcoMcpResource
  # Signs tokens the way Tapir's exchange does, with a key generated for this test run. Never load
  # this outside tests: it is the only token minting in this gem.
  module TestHelpers
    ISSUER = "https://issuer.test"
    KEY_ID = "postco-mcp-resource-test"
    SIGNING_KEY = OpenSSL::PKey::EC.generate("prime256v1")

    class << self
      def signing_key
        SIGNING_KEY
      end

      # Shaped as it arrives over HTTP, with string keys.
      def jwks
        JSON.parse(JSON.generate(keys: [JWT::JWK.new(signing_key, kid: KEY_ID).export]))
      end

      def key_fetcher
        -> { jwks }
      end

      # Trusts tokens from `mcp_token_for` with the same audience.
      def verifier(audience:)
        Verifier.new(issuer: ISSUER, audience:, keys: KeySet.new(fetcher: key_fetcher))
      end
    end

    # A claim set to nil in `overrides` is left out of the token.
    def mcp_token_for(audience:, shop_domain:, scopes:, signing_key: TestHelpers.signing_key, kid: KEY_ID,
      algorithm: "ES256", **overrides)
      now = Time.now.to_i
      claims = {
        iss: ISSUER,
        aud: audience,
        sub: "user:1",
        subject_type: "user",
        tid: "1",
        shop_domain: shop_domain,
        scp: scopes,
        cid: "https://client.example/oauth/client-metadata.json",
        gid: "1",
        jti: SecureRandom.uuid,
        ver: 1,
        iat: now,
        exp: now + 60,
      }.merge(overrides).compact

      JWT.encode(claims, signing_key, algorithm, { kid: kid }.compact)
    end
  end
end
