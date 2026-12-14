# postco_mcp_resource

The MCP endpoint for PostCo product APIs outside Tapir, such as Order Editing, Shoppr, and the
Upsell, Loyalty and Reviews engines.

The connector's Worker exchanges the AI host's token at Tapir for a 60-second token aimed at one
product API (RFC 8693). This gem verifies that token against Tapir's public keys, refuses any
request that names a shop itself, finds the app's shop from the token, audits every call, and
answers in the error shape the Worker reads. Each app supplies only its verifier, its shop lookup
and its stored Tapir shop id.

Not in this gem: minting tokens (Tapir does that), the shop tables, and product logic.

## What it checks

- ES256 signature against Tapir's JWKS, cached for 10 minutes. A token signed by a key the cache
  does not know triggers one refetch, at most every 30 seconds, so Tapir can rotate its key. While
  one request fetches, the others keep using the cached keys. Until the first fetch succeeds,
  requests answer 503 at once and a fetch is tried at most every 2 seconds. If refreshes keep
  failing, cached keys are trusted for at most 1 hour, then calls answer 503 until a fetch
  succeeds, tried at most every 30 seconds. The JWKS URL must be https outside localhost.
- `iss`, `exp` and `iat`, with 10 seconds of leeway. `aud` must be exactly this API's audience; a
  list of audiences is refused.
- `ver` is `1`; `tid`, `shop_domain`, `sub`, `gid` and `jti` are present, and `tid` and
  `shop_domain` are strings.
- The scope the controller declares is granted.
- No shop is named in the path, query or body, at any depth, in any spelling the Worker refuses.
- The app has an active shop for `shop_domain`, and its stored Tapir shop id equals `tid`.

It cannot check revocation: a token revoked at Tapir keeps working until it expires, at most 60
seconds later.

## Install

```ruby
# Gemfile
gem "postco_mcp_resource", git: "https://github.com/PostCo/postco-mcp-resource.git", tag: "v0.2.0"
```

It needs Ruby 3.3 or later, Rails (actionpack and activesupport) 7.2 or later, and jwt 2.7 through 3.x. An
engine's gemspec names it as `"postco_mcp_resource", "~> 0.2.0"`; the host app's Gemfile pins the
git tag, once for every engine.

## The endpoint

```ruby
# app/controllers/internal/v1/mcp/base_controller.rb
module Internal
  module V1
    module Mcp
      class BaseController < ActionController::API
        include PostcoMcpResource::Controller
        mcp_product "Order Editing"

        private

        def mcp_verifier = OrderEditing::Mcp.verifier          # nil answers 503 and is not reported
        def find_mcp_shop(claims) = Shop.active.find_by(shopify_domain: claims.shop_domain)  # nil or false answers 403
        def mcp_tenant_id(shop) = shop.tapir_shop_id            # or :unchecked where none is stored
      end
    end
  end
end

# app/controllers/internal/v1/mcp/shops_controller.rb
class Internal::V1::Mcp::ShopsController < Internal::V1::Mcp::BaseController
  requires_mcp_scope "order_editing.edits:read"

  def show = render(json: { shop: { shop_domain: current_shop.shopify_domain } })
end
```

An app outside Tapir builds its verifier once, at boot:

```ruby
# config/initializers/postco_mcp_resource.rb
issuer = ENV["MCP_OAUTH_ISSUER"]                             # the value Tapir mints `iss` from
OrderEditing::Mcp.verifier =
  issuer.present? ? PostcoMcpResource::Verifier.remote(issuer:, audience: "order-editing-api") : nil
```

An engine inside Tapir gets the issuer and an in-process key fetcher from the host, and builds one
verifier for its own audience on its configuration object, so the key cache lives as long as the
process. The base controller's `mcp_verifier` returns `PostcoReviews.config.mcp_verifier`.

```ruby
# lib/postco_reviews/configuration.rb
def mcp_verifier
  return if mcp_issuer.blank? || mcp_key_fetcher.nil?

  @mcp_verifier ||= PostcoMcpResource::Verifier.new(
    issuer: mcp_issuer, audience: "reviews-api", keys: PostcoMcpResource::KeySet.new(fetcher: mcp_key_fetcher),
  )
end
```

Built in the controller instead, it would be a new `KeySet`, and a new key fetch, on every call.
The setters for `mcp_issuer` and `mcp_key_fetcher` clear `@mcp_verifier`.

Rules worth knowing:

- Name the base controller's modules nested, as above, so `Shop` resolves to the app's or the
  engine's own model.
- A base controller missing `mcp_product`, `mcp_verifier`, `find_mcp_shop` or `mcp_tenant_id`,
  and a controller without its own `requires_mcp_scope`, answer a reported 500 to every call,
  and the contract test below fails. A scope declared on a parent does not cover a subclass.
- The concern's `rescue_from StandardError` overrides any `rescue_from` a parent controller
  declares. Inherit the base from `ActionController::API` (or `ActionController::Base`) directly,
  and add the base's own `rescue_from` after the `include`.
- `mcp_tenant_id` returns `:unchecked` only where the app stores no Tapir shop id for that shop;
  `nil` is refused.
- Raise `PostcoMcpResource::Error` subclasses from actions, or
  `PostcoMcpResource::Error.new(message, code:, http_status:)` for a code of the app's own. The
  Worker shows `error.code` and `error.message` to the model, so write the message for a merchant.

### The key fetcher

A `KeySet` fetcher is any callable that returns the JWKS as it arrives over HTTP: a Hash with
**string** keys, `{ "keys" => [{ "kty" => "EC", "crv" => "P-256", "kid" => "...", ... }] }`. A
fetcher that builds the document in process with symbol keys must convert them to strings
(`deep_stringify_keys`) before returning it.
Any other shape, or a document with no ES256 P-256 key with a string `kid`, is a failed fetch.

### Audit and reporting

Every call writes one audit event, after the reply is final, with the keys `Audit.event` builds.
The default sink logs it as one JSON line; override `mcp_audit(event)` to send it elsewhere. The
audit is best effort: a sink that raises is logged and the reply stands.

The gem decides when to report; `report_mcp_error(error, context)` decides where. The default
calls `Rails.error.report` at error level and logs one line with the cause chain and the first lines of the root error's backtrace. Every report is
error level.

| Failure | Reply | Reported |
|---|---|---|
| Verifier is nil | 503 | no: unset is how an app turns the endpoint off |
| JWKS fetch failed with no usable cached key | 503 | once per failed fetch, by the call that ran it, with the fetch error as `cause` |
| JWKS refresh failed while the cached key still verifies | unchanged | the same: once per failed fetch, by the call that ran it |
| Unexpected exception, or a controller without a scope | 500 | yes, with the claims' tenant and shop when there are any |
| A refusal (4xx) | 4xx | never; it is audited |
| A raising sink | unchanged | logged, never reported through the sink that failed |

## Tests

`PostcoMcpResource::TestHelpers` signs tokens with a key generated for the test run.
`TestHelpers.verifier(audience:)` trusts them; for an engine, set its issuer to
`TestHelpers::ISSUER` and its fetcher to `TestHelpers.key_fetcher` instead.

```ruby
include PostcoMcpResource::TestHelpers

token = mcp_token_for(audience: "order-editing-api", shop_domain: "acme.myshopify.com", scopes: ["order_editing.edits:read"])
```

`PostcoMcpResource::EndpointContract` runs the same refusals against every app's real endpoint:

```ruby
# test/integration/mcp_contract_test.rb
require "postco_mcp_resource/endpoint_contract"

class McpContractTest < ActionDispatch::IntegrationTest
  include PostcoMcpResource::EndpointContract

  setup { @was, OrderEditing::Mcp.verifier = OrderEditing::Mcp.verifier, PostcoMcpResource::TestHelpers.verifier(audience: mcp_audience) }
  teardown { OrderEditing::Mcp.verifier = @was }

  def mcp_audience = "order-editing-api"
  def mcp_shop_domain = shops(:acme).shopify_domain
  def mcp_scopes = ["order_editing.edits:read"]
  def mcp_tid = :unchecked                                    # or the shop's stored Tapir shop id

  def mcp_request(token:, params: {}, query: nil, body: nil, content_type: nil)
    path = "/internal/v1/mcp/shop"
    headers = { "Authorization" => ("Bearer #{token}" if token), "Content-Type" => content_type }.compact
    env = body ? { "RAW_POST_DATA" => body, "CONTENT_LENGTH" => body.bytesize.to_s } : {}
    get(query ? "#{path}?#{query}" : path, params:, headers:, env:)
    [response.status, response.parsed_body, response.headers]
  end
end
```

The contract skips its `tid` test when `mcp_tid` is `:unchecked`. Keep tests of the app's own shop
rules (uninstalled, banned, unsubscribed) in the app.

## Development

Each gemfile pins one jwt and one actionpack version:

```sh
for gemfile in gemfiles/jwt_*_actionpack_*.gemfile; do
  BUNDLE_GEMFILE=$gemfile bundle install && BUNDLE_GEMFILE=$gemfile bundle exec rake test
done
```
