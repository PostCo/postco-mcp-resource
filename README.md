# postco_mcp_resource

Checks the tokens the PostCo MCP connector sends to product APIs outside Tapir, such as Order
Editing and Shoppr.

The connector's Worker exchanges the AI host's token at Tapir for a 60-second token aimed at one
product API (RFC 8693). This gem verifies that token against Tapir's public keys and gives the app
the shop and scopes it carries. It holds plain Ruby objects only; each app writes a small controller
concern that calls them.

Not in this gem: minting tokens (Tapir does that), finding the shop (each app has its own table),
and product logic.

## What it checks

- ES256 signature against Tapir's JWKS, cached for 10 minutes. A token signed by a key the cache
  does not know triggers one refetch, at most every 30 seconds, so Tapir can rotate its key. While
  one request fetches, the others keep using the cached keys. Until the first fetch succeeds,
  requests answer 503 at once and a fetch is tried at most every 2 seconds. The JWKS URL must be
  https outside localhost.
- `iss`, `aud`, `exp` and `iat`, with 10 seconds of leeway.
- `ver` is `1`, and `tid`, `shop_domain`, `sub`, `gid` and `jti` are present.

It cannot check revocation: a token revoked at Tapir keeps working until it expires, at most 60
seconds later.

## Install

```ruby
# Gemfile
gem "postco_mcp_resource", git: "https://github.com/PostCo/postco-mcp-resource.git", tag: "v0.1.1"
```

It works with jwt 2.7 through 3.x.

The repository is private, so the build needs read access to it, for example
`BUNDLE_GITHUB__COM=x-access-token:<token>` in the build environment.

```ruby
# config/initializers/postco_mcp_resource.rb
issuer = ENV["MCP_OAUTH_ISSUER"].presence                  # the same value Tapir's MCP_OAUTH_ISSUER holds

PostcoMcpResource.configure do |config|
  config.issuer = issuer
  config.audience = "order-editing-api"                    # this app's audience name in Tapir's registry
  config.jwks_url = "#{issuer}/oauth/jwks"
  config.audit_hook = ->(event) { Rails.logger.info(event.to_json) }
end

# Fails the boot on a bad setting, such as an http JWKS URL, instead of failing each call.
Rails.application.config.after_initialize { PostcoMcpResource.verifier } if issuer
```

With `MCP_OAUTH_ISSUER` unset the app still boots, and its MCP endpoint should answer 503 rather
than call `PostcoMcpResource.verify!`.

## Sample concern

```ruby
# app/controllers/concerns/mcp_resource.rb
module McpResource
  extend ActiveSupport::Concern

  SCOPE = "order_editing.orders:read"

  included do
    # Otherwise Rails copies a JSON body under the controller's name ("shop" for ShopsController),
    # which the tenant guard refuses, and the audit records the body twice.
    wrap_parameters false

    rescue_from PostcoMcpResource::Error, with: :render_mcp_error
    rescue_from ActionController::ParameterMissing do |missing|
      render_mcp_error(PostcoMcpResource::InvalidArgumentError.new("Missing required parameter '#{missing.param}'."))
    end
    around_action :audit_mcp_call
    before_action :authenticate_mcp_call
    attr_reader :mcp_claims, :current_shop
  end

  private

  def authenticate_mcp_call
    @mcp_claims = PostcoMcpResource.verify!(bearer_token)
    mcp_claims.require_scope!(SCOPE)

    @current_shop = Shop.find_by(shopify_domain: mcp_claims.shop_domain)
    raise PostcoMcpResource::RetailerInactiveError, "Order Editing is not available for this retailer." if current_shop.nil?

    PostcoMcpResource::TenantGuard.check!(mcp_arguments)
  end

  # Path, query and body parameters: everything a caller chose.
  def mcp_arguments
    request.path_parameters.stringify_keys.except("controller", "action", "format")
      .merge(request.query_parameters, request.request_parameters)
  end

  def audit_mcp_call
    started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = nil
    yield
  rescue StandardError => e
    error = e
    raise
  ensure
    PostcoMcpResource::Audit.record(
      claims: mcp_claims,
      operation: "#{controller_name}##{action_name}",
      arguments: mcp_arguments,
      duration_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at) * 1000).round,
      correlation_id: request.request_id,
      error: error,
    )
  end

  def render_mcp_error(error)
    render(json: error.body(correlation_id: request.request_id), status: error.http_status)
  end

  def bearer_token
    request.headers["Authorization"].to_s[/\ABearer (.+)\z/i, 1]
  end
end
```

Raise `PostcoMcpResource::Error` subclasses from actions too (`NotFoundError`, `RateLimitedError`,
or `PostcoMcpResource::Error.new(message, code:, http_status:)` for a code of the app's own). The
Worker shows `error.code` and `error.message` to the model, so write the message for a merchant.

## Tests

`PostcoMcpResource::TestHelpers` signs tokens with a key generated for the test run, and
`PostcoMcpResource::EndpointContract` runs the same refusals against every app's real endpoint.

```ruby
# test/integration/mcp_contract_test.rb
require "postco_mcp_resource/endpoint_contract"

class McpContractTest < ActionDispatch::IntegrationTest
  include PostcoMcpResource::EndpointContract

  def mcp_shop_domain = shops(:acme).shopify_domain
  def mcp_scopes = [McpResource::SCOPE]

  def mcp_request(token:, params: {})
    headers = token ? { "Authorization" => "Bearer #{token}" } : {}
    get(mcp_orders_path, params: params, headers: headers)
    [response.status, response.parsed_body]
  end
end
```

Other tests can sign their own tokens:

```ruby
include PostcoMcpResource::TestHelpers

setup { PostcoMcpResource::TestHelpers.install! }

token = mcp_token_for(shop_domain: "acme.myshopify.com", scopes: ["order_editing.orders:read"])
```

## Development

```sh
bundle install
bundle exec rake test
```

To run against each supported jwt version:

```sh
BUNDLE_GEMFILE=gemfiles/jwt_2.gemfile bundle install && BUNDLE_GEMFILE=gemfiles/jwt_2.gemfile bundle exec rake test
BUNDLE_GEMFILE=gemfiles/jwt_3.gemfile bundle install && BUNDLE_GEMFILE=gemfiles/jwt_3.gemfile bundle exec rake test
```
