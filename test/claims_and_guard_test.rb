# frozen_string_literal: true

require "test_helper"

class ClaimsTest < Minitest::Test
  def claims(scopes)
    PostcoMcpResource::Claims.from_payload("scp" => scopes, "tid" => "1", "shop_domain" => "acme.myshopify.com")
  end

  def test_require_scope_passes_a_granted_scope
    assert_nil(claims(["order_editing.edits:read"]).require_scope!("order_editing.edits:read"))
  end

  def test_require_scope_refuses_an_ungranted_scope
    error = assert_raises(PostcoMcpResource::InsufficientScopeError) do
      claims(["returns.analytics:read"]).require_scope!("order_editing.edits:read")
    end

    assert_equal(403, error.http_status)
    assert_match("order_editing.edits:read", error.message)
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
    error = PostcoMcpResource::InvalidArgumentError.new("No such field.")

    assert_equal(
      { error: { code: "invalid_argument", message: "No such field.", correlation_id: "abc" } },
      error.body(correlation_id: "abc"),
    )
    assert_equal({ error: { code: "invalid_argument", message: "No such field." } }, error.body)
  end

  def test_internal_error_is_a_500
    error = PostcoMcpResource::InternalError.new("Reviews hit an unexpected error.")

    assert_equal([500, "internal_error"], [error.http_status, error.code])
  end

  def test_apps_can_add_their_own_codes
    error = PostcoMcpResource::Error.new("No such order.", code: "order_not_found", http_status: 404)

    assert_equal("order_not_found", error.body.dig(:error, :code))
  end
end

class AuditTest < Minitest::Test
  def setup
    @claims = PostcoMcpResource::Claims.from_payload(
      "tid" => "7", "shop_domain" => "acme.myshopify.com", "sub" => "shop:7", "subject_type" => "shop",
      "cid" => "https://client.example", "gid" => "9", "jti" => "j1", "scp" => [],
    )
  end

  def test_builds_one_event_with_the_shared_keys
    event = PostcoMcpResource::Audit.event(
      claims: @claims, operation: "orders#show", arguments: { "id" => "1" }, duration_ms: 12, correlation_id: "c1",
      error: nil,
    )

    assert_equal(
      {
        event: "mcp.resource.call", correlation_id: "c1", tenant_id: "7", shop_domain: "acme.myshopify.com",
        subject: "shop:7", subject_type: "shop", client: "https://client.example", grant_id: "9", token_id: "j1",
        operation: "orders#show", arguments: { "id" => "1" }, duration_ms: 12, outcome: "success",
      },
      event,
    )
  end

  def test_outcome_is_the_error_code_or_internal_error
    refused = PostcoMcpResource::Audit.event(
      claims: nil, operation: "o", arguments: {}, duration_ms: 1, correlation_id: nil,
      error: PostcoMcpResource::RetailerInactiveError.new("x"),
    )
    failed = PostcoMcpResource::Audit.event(
      claims: @claims, operation: "o", arguments: {}, duration_ms: 1, correlation_id: nil, error: RuntimeError.new,
    )

    assert_equal(["retailer_inactive", "internal_error"], [refused[:outcome], failed[:outcome]])
    refute(refused.key?(:tenant_id))
  end
end
