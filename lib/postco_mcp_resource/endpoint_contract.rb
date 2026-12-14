# frozen_string_literal: true

require "openssl"
require "securerandom"
require "postco_mcp_resource/test_helpers"

module PostcoMcpResource
  # Tests every app runs against its real MCP endpoint, so each one refuses the same tokens with
  # the same codes. Include it in a Minitest test class and define:
  #
  #   mcp_request(token:, params: {}) -> [status, body]
  #     Calls the endpoint. A nil token sends no Authorization header. `body` is the parsed JSON
  #     with string keys.
  #   mcp_shop_domain -> a myshopify domain the app has a shop for.
  #   mcp_scopes      -> scopes that let the endpoint answer.
  #   mcp_audience    -> the audience the app's verifier accepts.
  module EndpointContract
    include TestHelpers

    def test_mcp_contract_answers_a_valid_token
      status, = mcp_request(token: contract_token)

      assert_includes(200..299, status)
    end

    def test_mcp_contract_refuses_a_missing_token
      assert_mcp_refused(401, "connection_not_found", token: nil)
    end

    def test_mcp_contract_refuses_a_malformed_token
      assert_mcp_refused(401, "connection_not_found", token: "not-a-token")
    end

    def test_mcp_contract_refuses_an_expired_token
      now = Time.now.to_i

      assert_mcp_refused(401, "connection_not_found", token: contract_token(iat: now - 600, exp: now - 540))
    end

    def test_mcp_contract_refuses_a_token_for_another_audience
      assert_mcp_refused(401, "connection_not_found", token: contract_token(aud: "another-api"))
    end

    def test_mcp_contract_refuses_a_token_from_another_issuer
      assert_mcp_refused(401, "connection_not_found", token: contract_token(iss: "https://issuer.invalid"))
    end

    def test_mcp_contract_refuses_a_token_signed_by_an_unknown_key
      token = contract_token(signing_key: OpenSSL::PKey::EC.generate("prime256v1"), kid: "unknown-key")

      assert_mcp_refused(401, "connection_not_found", token: token)
    end

    def test_mcp_contract_refuses_a_token_signed_with_another_algorithm
      token = contract_token(signing_key: SecureRandom.hex(32), algorithm: "HS256", kid: TestHelpers::KEY_ID)

      assert_mcp_refused(401, "connection_not_found", token: token)
    end

    def test_mcp_contract_refuses_an_unsupported_token_version
      assert_mcp_refused(401, "connection_not_found", token: contract_token(ver: 2))
    end

    def test_mcp_contract_refuses_a_token_without_a_shop_domain
      assert_mcp_refused(401, "connection_not_found", token: contract_token(shop_domain: nil))
    end

    def test_mcp_contract_refuses_a_token_without_this_apis_scope
      assert_mcp_refused(403, "insufficient_scope", token: contract_token(scp: ["unrelated.scope:read"]))
    end

    def test_mcp_contract_refuses_a_shop_the_app_does_not_have
      token = contract_token(shop_domain: "unknown-#{SecureRandom.hex(4)}.myshopify.com")

      assert_mcp_refused(403, "retailer_inactive", token: token)
    end

    def test_mcp_contract_refuses_a_shop_named_in_the_arguments
      assert_mcp_refused(
        400,
        "invalid_argument",
        token: contract_token,
        params: { "shop_domain" => "other.myshopify.com" },
      )
    end

    def test_mcp_contract_refuses_a_shop_named_in_nested_arguments
      assert_mcp_refused(400, "invalid_argument", token: contract_token, params: { "filters" => { "shop_id" => "2" } })
    end

    def test_mcp_contract_refuses_a_shop_named_in_another_spelling
      assert_mcp_refused(400, "invalid_argument", token: contract_token, params: { "shopifyDomain" => "other.myshopify.com" })
    end

    private

    def contract_token(**overrides)
      mcp_token_for(**{ audience: mcp_audience, shop_domain: mcp_shop_domain, scopes: mcp_scopes }.merge(overrides))
    end

    def assert_mcp_refused(status, code, token:, params: {})
      actual_status, body = mcp_request(token: token, params: params)

      assert_equal(status, actual_status, "expected #{status} #{code}, got #{actual_status} #{body.inspect}")
      assert_equal(code, body.dig("error", "code"))
    end
  end
end
