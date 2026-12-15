# frozen_string_literal: true

require "openssl"
require "securerandom"
require "active_support/core_ext/string/inflections"
require "active_support/notifications"
require "postco_mcp_resource/test_helpers"
require "postco_mcp_resource/controller"

module PostcoMcpResource
  # Tests every app runs against its real MCP endpoint, so each one refuses the same tokens with
  # the same codes. Include it in a Minitest integration test and define:
  #
  #   mcp_request(token:, params: {}, query: nil, body: nil, content_type: nil) -> [status, body, headers]
  #     Calls the endpoint. A nil token sends no Authorization header. `params` are query
  #     parameters; `query` is a raw query string and `body` a raw request body, sent as given.
  #     `body` in the result is the parsed JSON with string keys.
  #   mcp_shop_domain -> a myshopify domain the app has a shop for.
  #   mcp_scopes      -> scopes that let the endpoint answer.
  #   mcp_audience    -> the audience the app's verifier accepts.
  #   mcp_tid         -> the Tapir shop id stored for that shop, or :unchecked where the app stores none.
  module EndpointContract
    include TestHelpers

    AUDIENCES = ["order-editing-api", "shoppr-api", "upsell-api", "loyalty-api", "reviews-api"].freeze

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

    def test_mcp_contract_refuses_a_token_for_every_other_postco_audience
      (AUDIENCES - [mcp_audience]).each do |audience|
        assert_mcp_refused(401, "connection_not_found", token: contract_token(aud: audience))
      end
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

    def test_mcp_contract_refuses_a_token_for_another_tapir_shop
      skip("This app stores no Tapir shop id, so it cannot compare tid.") if mcp_tid == :unchecked

      assert_mcp_refused(401, "connection_not_found", token: contract_token(tid: "#{mcp_tid}0"))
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

    def test_mcp_contract_refuses_a_shop_nested_under_a_key_the_query_and_body_share
      json = "application/json"
      assert_mcp_refused(
        400, "invalid_argument",
        token: contract_token, query: "filters=open", body: '{"filters":{"shop_id":"2"}}', content_type: json
      )
      assert_mcp_refused(
        400, "invalid_argument",
        token: contract_token, query: "filters[shop_id]=2", body: '{"filters":"open"}', content_type: json
      )
    end

    def test_mcp_contract_refuses_a_body_that_is_not_json
      assert_mcp_refused(400, "invalid_argument", token: contract_token, body: "{not json", content_type: "application/json")
    end

    def test_mcp_contract_refuses_a_malformed_query
      assert_mcp_refused(400, "invalid_argument", token: contract_token, query: "a=1&a[b]=2")
    end

    def test_mcp_contract_replies_are_not_stored
      [contract_token, nil].each do |token|
        _, _, headers = mcp_request(token:)

        assert_equal("no-store", headers["Cache-Control"])
      end
    end

    def test_mcp_contract_audits_each_call_once_with_the_reply_as_its_outcome
      [[contract_token, "success"], [nil, "connection_not_found"], [contract_token(scp: []), "insufficient_scope"]]
        .each do |token, outcome|
          events = capture_mcp_audit_events { mcp_request(token:) }

          assert_equal([outcome], events.map { |payload| payload[:event][:outcome] })
        end
    end

    def test_mcp_contract_the_base_defines_its_hooks
      base = mcp_base_controller
      missing = base.mcp_missing_hooks

      assert_empty(missing, "#{base.name} must define #{missing.join(", ")}")
    end

    def test_mcp_contract_every_controller_under_the_base_declares_a_scope
      base = mcp_base_controller
      unscoped = mcp_routed_controllers.select { |controller| controller <= base && controller.action_methods.any? }
        .reject(&:mcp_scope)

      assert_empty(unscoped.map(&:name), "these controllers under #{base.name} must call requires_mcp_scope")
    end

    # Public, so an app's own tests mint, refuse and capture the same way.

    def contract_token(**overrides)
      tid = mcp_tid == :unchecked ? "1" : mcp_tid.to_s
      mcp_token_for(**{ audience: mcp_audience, shop_domain: mcp_shop_domain, scopes: mcp_scopes, tid: }.merge(overrides))
    end

    def assert_mcp_refused(status, code, token:, **request)
      actual_status, body = mcp_request(token:, **request)

      assert_equal(status, actual_status, "expected #{status} #{code}, got #{actual_status} #{body.inspect}")
      assert_kind_of(Hash, body, "expected the connector's JSON error, got #{body.inspect}")
      assert_equal(code, body.dig("error", "code"))
    end

    # Runs the block and returns the payloads (`event:`, `controller:`) of the audits it wrote.
    def capture_mcp_audit_events(&)
      events = []
      test_thread = Thread.current
      record = ->(*, payload) { events << payload if Thread.current == test_thread }
      ActiveSupport::Notifications.subscribed(record, Controller::AUDIT_NOTIFICATION, &)
      events
    end

    private

    # The route sets searched for controllers; an app whose routes live elsewhere overrides it.
    def mcp_route_sets
      [Rails.application.routes]
    end

    # The topmost class that includes the concern, found from the controller that answered.
    def mcp_base_controller
      events = capture_mcp_audit_events { mcp_request(token: contract_token) }
      refute_empty(events, "the endpoint wrote no audit event, so it does not include PostcoMcpResource::Controller")

      controller = events.first.fetch(:controller)
      controller.ancestors.reverse.find { |ancestor| ancestor.is_a?(Class) && ancestor.include?(Controller) }
    end

    # Routed controllers only, following mounts, so nothing unrouted is loaded or checked.
    def mcp_routed_controllers(route_sets = mcp_route_sets)
      route_sets.flat_map do |route_set|
        route_set.routes.flat_map do |route|
          mounted = mcp_mounted_route_set(route.app)
          next mcp_routed_controllers([mounted]) if mounted

          name = route.defaults[:controller]
          name ? [ActiveSupport::Inflector.safe_constantize("#{name.camelize}Controller")].compact : []
        end
      end.uniq
    end

    def mcp_mounted_route_set(app)
      3.times do
        return app if app.is_a?(ActionDispatch::Routing::RouteSet)
        return app.routes if app.respond_to?(:routes) && app.routes.is_a?(ActionDispatch::Routing::RouteSet)
        break unless app.respond_to?(:app)

        app = app.app
      end
      nil
    end
  end
end
