# frozen_string_literal: true

require "test_helper"

class ClaimsTest < Minitest::Test
  def claims(scopes)
    PostcoMcpResource::Claims.from_payload("scp" => scopes, "tid" => "1", "shop_domain" => "acme.myshopify.com")
  end

  def test_require_scope_passes_a_granted_scope
    assert_nil(claims(["order_editing.orders:read"]).require_scope!("order_editing.orders:read"))
  end

  def test_require_scope_refuses_an_ungranted_scope
    error = assert_raises(PostcoMcpResource::InsufficientScopeError) do
      claims(["returns.analytics:read"]).require_scope!("order_editing.orders:read")
    end

    assert_equal(403, error.http_status)
    assert_match("order_editing.orders:read", error.message)
  end

  def test_require_any_scope_needs_one_of_the_accepted_scopes
    granted = claims(["order_editing.orders:read"])

    assert_nil(granted.require_any_scope!(["order_editing.orders:read", "order_editing.orders:write"]))
    assert_raises(PostcoMcpResource::InsufficientScopeError) { granted.require_any_scope!(["shoppr.size_charts:read"]) }
  end

  def test_a_missing_scope_claim_grants_nothing
    assert_empty(PostcoMcpResource::Claims.from_payload({}).scopes)
  end
end

class TenantGuardTest < Minitest::Test
  def test_passes_arguments_without_a_shop
    assert_nil(PostcoMcpResource::TenantGuard.check!({ "order_id" => "1" }, { "filters" => { "status" => "open" } }))
  end

  def test_refuses_a_shop_at_any_depth_and_any_case
    error = assert_raises(PostcoMcpResource::InvalidArgumentError) do
      PostcoMcpResource::TenantGuard.check!(
        { "Shop_Domain" => "other.myshopify.com" },
        { "filters" => [{ "retailer_id" => "2" }] },
      )
    end

    assert_equal(400, error.http_status)
    assert_equal("invalid_argument", error.code)
    assert_equal(
      "This API does not accept Shop_Domain, retailer_id. The retailer is determined by the credential.",
      error.message,
    )
  end

  def test_refuses_the_spellings_the_worker_refuses
    ["shopId", "shop-domain", "SHOP DOMAIN", "shopifyDomain", "myshopify_domain", "tenantId"].each do |key|
      assert_raises(PostcoMcpResource::InvalidArgumentError, key) do
        PostcoMcpResource::TenantGuard.check!({ "filters" => { key => "other" } })
      end
    end
  end

  def test_passes_keys_that_only_contain_a_forbidden_word
    assert_nil(PostcoMcpResource::TenantGuard.check!({ "shop_currency" => "USD", "store_credit" => "1" }))
  end

  def test_reads_parameters_objects
    params = Struct.new(:hash) { def to_unsafe_h = hash }.new({ "store_id" => "2" })

    assert_raises(PostcoMcpResource::InvalidArgumentError) { PostcoMcpResource::TenantGuard.check!(params) }
  end
end

class ErrorTest < Minitest::Test
  def test_body_matches_the_shape_the_worker_reads
    error = PostcoMcpResource::RateLimitedError.new("Too many calls.")

    assert_equal(
      { error: { code: "rate_limited", message: "Too many calls.", correlation_id: "abc" } },
      error.body(correlation_id: "abc"),
    )
    assert_equal({ error: { code: "rate_limited", message: "Too many calls." } }, error.body)
  end

  def test_apps_can_add_their_own_codes
    error = PostcoMcpResource::Error.new("No such order.", code: "order_not_found", http_status: 404)

    assert_equal("order_not_found", error.body.dig(:error, :code))
  end
end

class AuditTest < Minitest::Test
  include ConfiguredGem

  def setup
    @events = []
    PostcoMcpResource.config.audit_hook = ->(event) { @events << event }
    @claims = PostcoMcpResource::Claims.from_payload(
      "tid" => "7", "shop_domain" => "acme.myshopify.com", "sub" => "shop:7", "subject_type" => "shop",
      "cid" => "https://client.example", "gid" => "9", "jti" => "j1", "scp" => [],
    )
  end

  def test_records_one_event_with_the_shared_keys
    PostcoMcpResource::Audit.record(
      claims: @claims, operation: "orders#show", arguments: { "id" => "1" }, duration_ms: 12, correlation_id: "c1",
    )

    assert_equal(
      {
        event: "mcp.resource.call", correlation_id: "c1", tenant_id: "7", shop_domain: "acme.myshopify.com",
        subject: "shop:7", subject_type: "shop", client: "https://client.example", grant_id: "9", token_id: "j1",
        operation: "orders#show", arguments: { "id" => "1" }, duration_ms: 12, outcome: "success",
      },
      @events.first,
    )
    assert_equal(1, @events.size)
  end

  def test_outcome_is_the_error_code_or_internal_error
    PostcoMcpResource::Audit.record(
      claims: nil, operation: "o", arguments: {}, duration_ms: 1, error: PostcoMcpResource::NotFoundError.new("x"),
    )
    PostcoMcpResource::Audit.record(claims: @claims, operation: "o", arguments: {}, duration_ms: 1, error: RuntimeError.new)

    assert_equal(["not_found", "internal_error"], @events.map { |event| event[:outcome] })
    refute(@events.first.key?(:tenant_id))
  end

  def test_does_nothing_without_a_hook
    PostcoMcpResource.config.audit_hook = nil

    assert_nil(PostcoMcpResource::Audit.record(claims: @claims, operation: "o", arguments: {}, duration_ms: 1))
  end
end
