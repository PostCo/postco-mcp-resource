# frozen_string_literal: true

require "test_helper"
require "postco_mcp_resource/endpoint_contract"

# A stand-in for an app's endpoint, doing what the README's sample concern does, so the contract
# is proven runnable before an app adopts it.
class EndpointContractTest < Minitest::Test
  include PostcoMcpResource::EndpointContract

  SHOPS = ["acme.myshopify.com"].freeze
  VERIFIER = PostcoMcpResource::TestHelpers.verifier(audience: AUDIENCE)

  def mcp_shop_domain = "acme.myshopify.com"
  def mcp_scopes = [SCOPE]
  def mcp_audience = AUDIENCE

  def mcp_request(token:, params: {})
    claims = VERIFIER.verify(token)
    claims.require_scope!(SCOPE)
    unless SHOPS.include?(claims.shop_domain)
      raise PostcoMcpResource::RetailerInactiveError, "Order Editing is not available for this retailer."
    end

    PostcoMcpResource::TenantGuard.check!(params)
    [200, { "orders" => [] }]
  rescue PostcoMcpResource::Error => e
    [e.http_status, JSON.parse(JSON.generate(e.body(correlation_id: "test")))]
  end
end
