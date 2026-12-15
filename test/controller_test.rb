# frozen_string_literal: true

require "dummy_app"
require "postco_mcp_resource/endpoint_contract"

class ControllerTest < DummyIntegrationTest
  class ReportCollector
    attr_reader :reports

    def initialize
      @reports = []
    end

    def report(error, handled:, severity:, context:, source:)
      @reports << { error:, handled:, severity:, context:, source: }
    end
  end

  def setup
    @collector = ReportCollector.new
    ActiveSupport.error_reporter.subscribe(@collector)
  end

  def teardown
    ActiveSupport.error_reporter.unsubscribe(@collector)
  end

  # Audit

  def test_audits_a_success_once_with_the_shared_keys
    status, = mcp_request(token: token(tid: "1"))

    assert_equal(200, status)
    assert_equal(1, Dummy.audit_events.size)
    event = Dummy.audit_events.first
    assert_equal("success", event[:outcome])
    assert_equal("dummy/shops#show", event[:operation])
    assert_equal(response.headers["X-Request-Id"], event[:correlation_id])
    assert_equal(["1", "acme.myshopify.com"], event.values_at(:tenant_id, :shop_domain))
  end

  def test_audits_a_refusal_once_without_claims
    status, = mcp_request(token: nil)

    assert_equal(401, status)
    assert_equal(["connection_not_found"], Dummy.audit_events.map { |event| event[:outcome] })
    refute(Dummy.audit_events.first.key?(:tenant_id))
  end

  def test_audits_an_unexpected_error_as_internal_error
    mcp_request(token:, path: "/internal/v1/mcp/probes/fail")

    assert_equal(["internal_error"], Dummy.audit_events.map { |event| event[:outcome] })
  end

  def test_a_missing_parameter_is_an_audited_invalid_argument
    status, body = mcp_request(token:, path: "/internal/v1/mcp/probes/needs")

    assert_equal(400, status)
    assert_equal("Missing required parameter 'order_id'.", body.dig("error", "message"))
    assert_equal(["invalid_argument"], Dummy.audit_events.map { |event| event[:outcome] })
    assert_empty(@collector.reports)
  end

  def test_audits_an_exception_outside_standard_error_as_internal_error
    assert_raises(NotImplementedError) { mcp_request(token:, path: "/internal/v1/mcp/probes/not_implemented") }
    assert_raises(Dummy::Interrupted) { mcp_request(token:, path: "/internal/v1/mcp/probes/exception") }

    assert_equal(["internal_error", "internal_error"], Dummy.audit_events.map { |event| event[:outcome] })
  end

  def test_a_raising_audit_subscriber_does_not_drop_the_audit_event
    raising = ->(*) { raise "subscriber down" }

    ActiveSupport::Notifications.subscribed(raising, PostcoMcpResource::Controller::AUDIT_NOTIFICATION) do
      assert_equal(200, mcp_request(token:).first)
    end
    assert_equal(["success"], Dummy.audit_events.map { |event| event[:outcome] })
  end

  def test_the_default_audit_writes_one_json_line
    Dummy.audit_sink = nil

    mcp_request(token:, params: { "order_id" => "1" })

    line = Dummy::LOG.string.lines.find { |entry| entry.include?("mcp.resource.call") }
    event = JSON.parse(line[line.index("{")..])
    assert_equal(["success", { "order_id" => "1" }], event.values_at("outcome", "arguments"))
  end

  # A raising audit or report sink never changes the reply

  def test_a_raising_audit_sink_keeps_a_success
    Dummy.audit_sink = ->(_event) { raise "audit down" }

    status, body = mcp_request(token:)

    assert_equal(200, status)
    assert_equal("acme.myshopify.com", body.dig("shop", "shop_domain"))
    assert_includes(Dummy::LOG.string, "mcp_audit raised RuntimeError: audit down")
  end

  def test_a_raising_audit_sink_keeps_a_refusal
    Dummy.audit_sink = ->(_event) { raise "audit down" }

    assert_reply(401, "connection_not_found", token: nil)
  end

  def test_a_raising_report_sink_keeps_a_success_and_a_refusal
    Dummy.report_sink = ->(*) { raise "tracker down" }

    assert_equal(200, mcp_request(token:).first)
    assert_reply(401, "connection_not_found", token: nil)
  end

  def test_a_raising_report_sink_keeps_the_keys_unavailable_reply
    Dummy.report_sink = ->(*) { raise "tracker down" }
    Dummy.verifier = verifier_with_keys(-> { raise SocketError, "down" })

    assert_reply(503, "service_unavailable", token:)
    assert_includes(Dummy::LOG.string, "report_mcp_error raised RuntimeError: tracker down")
  end

  def test_a_raising_report_sink_keeps_the_internal_error_reply
    Dummy.report_sink = ->(*) { raise "tracker down" }

    assert_reply(500, "internal_error", token:, path: "/internal/v1/mcp/probes/fail")
    assert_equal(["internal_error"], Dummy.audit_events.map { |event| event[:outcome] })
  end

  def test_raising_audit_and_report_sinks_together_keep_the_internal_error_reply
    Dummy.report_sink = ->(*) { raise "tracker down" }
    Dummy.audit_sink = ->(_event) { raise "audit down" }

    assert_reply(500, "internal_error", token:, path: "/internal/v1/mcp/probes/fail")
  end

  def test_an_error_after_a_render_replaces_the_body
    assert_reply(500, "internal_error", token:, path: "/internal/v1/mcp/probes/render_then_fail")
    assert_reply(400, "invalid_argument", token:, path: "/internal/v1/mcp/probes/refuse_after_render")
  end

  # Reporting

  def test_reports_an_unexpected_error_at_error_level_with_its_context
    _, body = mcp_request(token:, path: "/internal/v1/mcp/probes/fail")

    assert_equal(1, @collector.reports.size)
    report = @collector.reports.first
    assert_equal("boom", report[:error].message)
    assert_equal([true, :error, "application"], report.values_at(:handled, :severity, :source))
    assert_equal(
      {
        mcp_operation: "dummy/probes#fail", correlation_id: body.dig("error", "correlation_id"), tenant_id: "1",
        shop_domain: "acme.myshopify.com",
      },
      report[:context].slice(:mcp_operation, :correlation_id, :tenant_id, :shop_domain),
    )
    assert_match(/\[postco_mcp_resource\] RuntimeError: boom .*"mcp_operation":"dummy\/probes#fail"/, Dummy::LOG.string)
    assert_match(/dummy_app\.rb:\d+:in .*fail/, Dummy::LOG.string)
  end

  def test_the_internal_error_reply_names_the_product_and_carries_the_correlation_id
    status, body = mcp_request(token:, path: "/internal/v1/mcp/probes/fail")

    assert_equal(500, status)
    assert_equal(
      {
        "error" => {
          "code" => "internal_error", "message" => "Dummy hit an unexpected error.",
          "correlation_id" => response.headers["X-Request-Id"],
        },
      },
      body,
    )
  end

  def test_refusals_are_never_reported
    mcp_request(token: nil)
    mcp_request(token: token(scp: []))
    mcp_request(token: token(shop_domain: "other.myshopify.com"))

    assert_empty(@collector.reports)
  end

  def test_an_unconfigured_endpoint_answers_503_without_a_report
    Dummy.verifier = nil

    status, body = mcp_request(token:)

    assert_equal([503, "Dummy can't check credentials right now."], [status, body.dig("error", "message")])
    assert_equal(["service_unavailable"], Dummy.audit_events.map { |event| event[:outcome] })
    assert_empty(@collector.reports)
  end

  def test_a_failed_key_fetch_is_reported_once_with_its_cause
    Dummy.verifier = verifier_with_keys(-> { raise SocketError, "down" })

    status, body = mcp_request(token:)
    second_status, = mcp_request(token:)

    assert_equal([503, 503], [status, second_status])
    assert_equal("Dummy can't check credentials right now.", body.dig("error", "message"))
    assert_equal(1, @collector.reports.size)
    report = @collector.reports.first
    assert_kind_of(PostcoMcpResource::KeySet::UnavailableError, report[:error])
    assert_kind_of(SocketError, report[:error].cause)
    assert_equal(:error, report[:severity])
    assert_equal(
      { mcp_operation: "dummy/shops#show", correlation_id: body.dig("error", "correlation_id") },
      report[:context].slice(:mcp_operation, :correlation_id, :tenant_id, :shop_domain),
    )
    assert_match(/KeySet::UnavailableError: .* <- caused by SocketError: down/, Dummy::LOG.string)
  end

  def test_a_failed_refresh_is_reported_once_while_the_cached_key_still_answers
    now = 0
    fail_fetch = false
    Dummy.verifier = verifier_with_keys(
      -> { fail_fetch ? raise(SocketError, "down") : PostcoMcpResource::TestHelpers.jwks }, clock: -> { now },
    )
    assert_equal(200, mcp_request(token:).first)
    fail_fetch = true
    now += 601

    status, = mcp_request(token:)
    correlation_id = response.headers["X-Request-Id"]
    second_status, = mcp_request(token:)

    assert_equal([200, 200], [status, second_status])
    assert_equal(1, @collector.reports.size)
    report = @collector.reports.first
    assert_kind_of(PostcoMcpResource::KeySet::UnavailableError, report[:error])
    assert_kind_of(SocketError, report[:error].cause)
    assert_equal(:error, report[:severity])
    assert_equal(
      { mcp_operation: "dummy/shops#show", correlation_id: },
      report[:context].slice(:mcp_operation, :correlation_id, :tenant_id, :shop_domain),
    )
  end

  def test_a_missing_scope_is_a_reported_500_before_the_token_is_read
    status, body = mcp_request(token: nil, path: "/internal/v1/mcp/unscoped")

    assert_equal([500, "internal_error"], [status, body.dig("error", "code")])
    assert_equal([PostcoMcpResource::Controller::MissingScopeError], @collector.reports.map { |report| report[:error].class })
  end

  def test_a_scope_declared_on_a_parent_does_not_cover_a_subclass
    status, body = mcp_request(token:, path: "/internal/v1/mcp/engine/inheriting")

    assert_equal([500, "internal_error"], [status, body.dig("error", "code")])
    assert_equal([PostcoMcpResource::Controller::MissingScopeError], @collector.reports.map { |report| report[:error].class })
  end

  def test_a_missing_scope_is_refused_before_the_shop_lookup_even_for_an_unknown_shop
    assert_reply(403, "insufficient_scope", token: token(scp: [], shop_domain: "unknown.myshopify.com"))
    assert_equal(0, Dummy.lookups)
  end

  # Tenant

  def test_a_token_for_another_tapir_shop_is_refused
    status, body = mcp_request(token: token(tid: "2"))

    assert_equal([401, "connection_not_found"], [status, body.dig("error", "code")])
    assert_equal("The credential presented does not match this store.", body.dig("error", "message"))
  end

  def test_a_shop_with_no_stored_tenant_is_refused
    Dummy.shops["acme.myshopify.com"].tenant_id = nil

    assert_reply(401, "connection_not_found", token:)
  end

  def test_an_unchecked_tenant_answers_any_tid
    Dummy.shops["acme.myshopify.com"].tenant_id = :unchecked

    assert_equal(200, mcp_request(token: token(tid: "99")).first)
  end

  def test_the_tenant_is_compared_as_a_string
    Dummy.shops["acme.myshopify.com"].tenant_id = 7

    assert_equal(200, mcp_request(token: token(tid: "7")).first)
    assert_reply(401, "connection_not_found", token: token(tid: "07"))
  end

  def test_a_shop_lookup_answering_false_is_refused
    Dummy.shops["acme.myshopify.com"] = false

    assert_reply(403, "retailer_inactive", token:)
  end

  def test_the_tenant_guard_runs_before_the_shop_lookup
    assert_reply(400, "invalid_argument", token: token(shop_domain: "unknown.myshopify.com"), params: { "shop_id" => "2" })
    assert_equal(0, Dummy.lookups)
  end

  # Arguments

  def test_answers_a_path_argument_that_names_no_shop
    assert_equal(200, mcp_request(token:, path: "/internal/v1/mcp/orders/7").first)
  end

  def test_refuses_a_shop_named_in_a_path_argument
    assert_reply(400, "invalid_argument", token:, path: "/internal/v1/mcp/shops/2")
  end

  def test_an_unparseable_json_body_is_an_audited_invalid_argument
    status, body = mcp_request(token:, body: "{bad", content_type: "application/json")

    assert_equal([400, "The request body is not valid JSON."], [status, body.dig("error", "message")])
    assert_equal(["invalid_argument"], Dummy.audit_events.map { |event| event[:outcome] })
  end

  def test_a_malformed_query_is_an_invalid_argument_audited_without_arguments_or_claims
    status, body = mcp_request(token:, query: "a=1&a[b]=2")

    assert_equal([400, "The request's arguments could not be read."], [status, body.dig("error", "message")])
    event = Dummy.audit_events.sole
    assert_equal(["invalid_argument", {}], event.values_at(:outcome, :arguments))
    refute(event.key?(:tenant_id))
  end

  def test_an_invalid_content_type_is_an_invalid_argument
    assert_reply(400, "invalid_argument", token:, body: '{"a":1}', content_type: "not a type")
    assert_equal({}, Dummy.audit_events.sole[:arguments])
  end

  def test_a_json_body_is_not_wrapped_under_the_controller_name
    post("/internal/v1/mcp/shop", params: '{"order_id":"1"}',
      headers: { "Authorization" => "Bearer #{token}", "Content-Type" => "application/json" })

    assert_equal(200, response.status)
    assert_equal({ "order_id" => "1" }, Dummy.audit_events.sole[:arguments])
  end

  def test_refuses_a_shop_hidden_under_a_key_the_query_and_body_share
    json = "application/json"
    assert_reply(400, "invalid_argument", token:, query: "filters=open", body: '{"filters":{"shop_id":"2"}}', content_type: json)
    assert_reply(400, "invalid_argument", token:, query: "filters[shop_id]=2", body: '{"filters":"open"}', content_type: json)
  end

  def test_reads_a_bearer_token_in_any_case_with_spaces_around_it
    assert_equal(200, mcp_raw_authorization("bearer   #{token}  "))
    assert_equal(401, mcp_raw_authorization("Basic #{token}"))
  end

  # Response and instrumentation

  def test_every_reply_is_not_stored_and_skips_the_session
    [[token, nil], [nil, nil], [token, "a=1&a[b]=2"]].each do |bearer, query|
      _, _, headers = mcp_request(token: bearer, query:)

      assert_equal("no-store", headers["Cache-Control"])
      assert(Dummy.session_skipped)
    end
  end

  def test_adds_the_shop_to_the_request_log_payload
    payloads = []
    callback = ->(*, payload) { payloads << payload }
    ActiveSupport::Notifications.subscribed(callback, "process_action.action_controller") { mcp_request(token:) }

    assert_equal(["acme.myshopify.com", 11], payloads.sole.values_at(:shop_domain, :shop_id))
  end

  # Class checks

  def test_the_concerns_settings_are_not_actions
    assert_empty(Dummy::ShopsController.action_methods.grep(/mcp/))
  end

  def test_a_base_controller_missing_a_hook_answers_a_reported_500_before_anything_else
    2.times do
      assert_reply(500, "internal_error", token: nil, path: "/internal/v1/mcp/hookless/shop")
    end

    assert_equal(2, @collector.reports.size)
    error = @collector.reports.first[:error]
    assert_kind_of(PostcoMcpResource::Controller::MissingHookError, error)
    assert_equal("Dummy::HooklessShopsController must define mcp_product, mcp_tenant_id", error.message)
  end

  def test_an_error_in_a_class_body_is_raised_as_itself
    assert_raises(NameError) do
      Dummy.module_eval(<<~RUBY, __FILE__, __LINE__ + 1)
        class BrokenController < ActionController::API
          include PostcoMcpResource::Controller
          undefined_setting
        end
      RUBY
    end
  end

  def test_the_contract_ignores_an_unrouted_controller_a_test_defines_under_the_base
    result = contract(path: "/internal/v1/mcp/shop").new("test_mcp_contract_every_controller_under_the_base_declares_a_scope").run

    assert_empty(result.failures)
  end

  def test_the_contract_finds_a_base_missing_a_hook
    result = contract(path: "/internal/v1/mcp/hookless/shop").new("test_mcp_contract_the_base_defines_its_hooks").run

    assert_equal(1, result.failures.size)
    assert_match("mcp_product, mcp_tenant_id", result.failures.first.message)
  end

  def test_the_contract_says_so_when_the_endpoint_wrote_no_audit
    result = contract(path: "/internal/v1/mcp/plain").new("test_mcp_contract_every_controller_under_the_base_declares_a_scope").run

    assert_equal(1, result.failures.size)
    assert_kind_of(Minitest::Assertion, result.failures.first)
    assert_match("no audit event", result.failures.first.message)
  end

  def test_the_contract_finds_a_controller_that_declares_no_scope
    result = contract(path: "/internal/v1/mcp/loose/shop")
      .new("test_mcp_contract_every_controller_under_the_base_declares_a_scope").run

    assert_equal(1, result.failures.size)
    assert_match("Dummy::LooseUnscopedController", result.failures.first.message)
    assert_match("Dummy::LooseInheritingController", result.failures.first.message)
    refute_match("LooseAbstractController", result.failures.first.message)
  end

  # A test-only controller under the endpoint's base, as an app's test file might define one.
  class Dummy::TestOnlyController < Dummy::BaseController
    def show = head(:ok)
  end

  # A contract test class aimed at another endpoint, run by hand rather than by Minitest.
  def contract(path:)
    Class.new(DummyIntegrationTest) do
      include PostcoMcpResource::EndpointContract

      def self.runnable_methods = []

      define_method(:mcp_request) { |**request| super(**request, path:) }
      def mcp_shop_domain = "acme.myshopify.com"
      def mcp_scopes = [SCOPE]
      def mcp_audience = AUDIENCE
      def mcp_tid = "1"
      def mcp_route_sets = [Dummy::ROUTES]
    end
  end

  private

  def token(**overrides)
    mcp_token_for(**{ audience: AUDIENCE, shop_domain: "acme.myshopify.com", scopes: [SCOPE] }.merge(overrides))
  end

  def verifier_with_keys(fetcher, **options)
    PostcoMcpResource::Verifier.new(
      issuer: PostcoMcpResource::TestHelpers::ISSUER, audience: AUDIENCE,
      keys: PostcoMcpResource::KeySet.new(fetcher:, **options),
    )
  end

  def mcp_raw_authorization(value)
    get("/internal/v1/mcp/shop", headers: { "Authorization" => value })
    response.status
  end

  def assert_reply(status, code, token:, **request)
    actual_status, body, headers = mcp_request(token:, **request)

    assert_equal([status, code], [actual_status, body.dig("error", "code")], body.inspect)
    assert_equal("no-store", headers["Cache-Control"])
  end
end
