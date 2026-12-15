# frozen_string_literal: true

require "dummy_app"
require "postco_mcp_resource/endpoint_contract"

# Runs the contract against the dummy endpoint, the way an app's test includes it.
class EndpointContractTest < DummyIntegrationTest
  include PostcoMcpResource::EndpointContract

  def mcp_shop_domain = "acme.myshopify.com"
  def mcp_scopes = [SCOPE]
  def mcp_audience = AUDIENCE
  def mcp_tid = "1"
  def mcp_route_sets = [Dummy::ROUTES]
end

class UncheckedTenantContractTest < DummyIntegrationTest
  include PostcoMcpResource::EndpointContract

  def setup
    Dummy.shops["acme.myshopify.com"].tenant_id = :unchecked
  end

  def mcp_shop_domain = "acme.myshopify.com"
  def mcp_scopes = [SCOPE]
  def mcp_audience = AUDIENCE
  def mcp_tid = :unchecked
  def mcp_route_sets = [Dummy::ROUTES]
end
