# frozen_string_literal: true

require "test_helper"
require "logger"
require "stringio"
require "action_controller"
require "action_dispatch/testing/integration"
require "postco_mcp_resource/controller"

# A Rails-free stand-in for an app's MCP endpoint: actionpack only, with what a Rails app's default
# middleware and settings would add that the concern depends on.
module Dummy
  Shop = Struct.new(:id, :domain, :tenant_id)

  LOG = StringIO.new

  class << self
    attr_accessor :verifier, :shops, :audit_events, :audit_sink, :report_sink, :lookups, :session_skipped

    def reset!
      LOG.truncate(0)
      LOG.rewind
      self.verifier = PostcoMcpResource::TestHelpers.verifier(audience: AUDIENCE)
      self.shops = { "acme.myshopify.com" => Shop.new(11, "acme.myshopify.com", 1) }
      self.audit_events = []
      self.audit_sink = ->(event) { audit_events << event }
      self.report_sink = nil
      self.lookups = 0
    end
  end

  Interrupted = Class.new(Exception)

  ActionController::API.logger = Logger.new(LOG)
  ActionController::API.wrap_parameters format: [:json]

  # What each app's base controller defines.
  module Hooks
    private

    def mcp_verifier = Dummy.verifier

    def find_mcp_shop(claims)
      Dummy.lookups += 1
      Dummy.shops[claims.shop_domain]
    end

    def mcp_tenant_id(shop) = shop.tenant_id
    def mcp_audit(event) = Dummy.audit_sink ? Dummy.audit_sink.call(event) : super
    def report_mcp_error(error, context) = Dummy.report_sink ? Dummy.report_sink.call(error, context) : super
  end

  class BaseController < ActionController::API
    include PostcoMcpResource::Controller
    include Hooks
    mcp_product "Dummy"
  end

  class ShopsController < BaseController
    requires_mcp_scope SCOPE

    def show
      render json: { shop: { shop_domain: current_shop.domain } }
    end
  end

  class ProbesController < BaseController
    requires_mcp_scope SCOPE

    def needs
      render json: { order_id: params.require(:order_id) }
    end

    def fail
      raise "boom"
    end

    def render_then_fail
      render json: { ok: true }
      raise "after render"
    end

    def not_implemented
      raise NotImplementedError, "later"
    end

    def exception
      raise Dummy::Interrupted, "timed out"
    end

    def refuse_after_render
      render json: { ok: true }
      raise PostcoMcpResource::InvalidArgumentError, "Too late."
    end
  end

  # Its own base, so the contract's every-controller-declares-a-scope check does not see it.
  class UnscopedController < ActionController::API
    include PostcoMcpResource::Controller
    include Hooks
    mcp_product "Dummy"

    def show = head(:ok)
  end

  # A second base with one controller that forgot its scope, for the contract's own test.
  class LooseBaseController < ActionController::API
    include PostcoMcpResource::Controller
    include Hooks
    mcp_product "Dummy"
  end

  class LooseShopsController < LooseBaseController
    requires_mcp_scope SCOPE

    def show = head(:ok)
  end

  class LooseUnscopedController < LooseBaseController
    def show = head(:ok)
  end

  # A parent's scope does not cover it.
  class LooseInheritingController < LooseShopsController
    def show = head(:ok)
  end

  # An abstract intermediate with no actions needs no scope.
  class LooseAbstractController < LooseBaseController; end

  # A base that forgot a hook and its product.
  class HooklessBaseController < ActionController::API
    include PostcoMcpResource::Controller

    private

    def mcp_verifier = Dummy.verifier
    def find_mcp_shop(claims) = Dummy.shops[claims.shop_domain]
  end

  class HooklessShopsController < HooklessBaseController
    requires_mcp_scope SCOPE

    def show = head(:ok)
  end

  # Mounted like an engine's routes, so the contract's route walk is proven to follow mounts.
  ENGINE_ROUTES = ActionDispatch::Routing::RouteSet.new
  ENGINE_ROUTES.draw do
    scope module: "dummy" do
      get "unscoped", to: "loose_unscoped#show"
      get "inheriting", to: "loose_inheriting#show"
    end
  end

  ROUTES = ActionDispatch::Routing::RouteSet.new
  ROUTES.draw do
    mount ENGINE_ROUTES => "/internal/v1/mcp/engine"
    scope "internal/v1/mcp", module: "dummy" do
      get "shop", to: "shops#show"
      post "shop", to: "shops#show"
      get "shops/:shop_id", to: "shops#show"
      get "orders/:id", to: "shops#show"
      get "probes/needs", to: "probes#needs"
      get "probes/fail", to: "probes#fail"
      get "probes/render_then_fail", to: "probes#render_then_fail"
      get "probes/refuse_after_render", to: "probes#refuse_after_render"
      get "probes/not_implemented", to: "probes#not_implemented"
      get "probes/exception", to: "probes#exception"
      get "unscoped", to: "unscoped#show"
      get "loose/shop", to: "loose_shops#show"
      get "hookless/shop", to: "hookless_shops#show"
    end
    scope "internal/v1/mcp" do
      get "plain", to: ->(_env) { [200, { "content-type" => "application/json" }, ["{}"]] }
    end
  end

  APP = Rack::Builder.new do
    use ActionDispatch::RequestId, header: "X-Request-Id"
    run lambda { |env|
      env["action_dispatch.logger"] = ActionController::API.logger
      session_options = env[Rack::RACK_SESSION_OPTIONS] = {}
      ROUTES.call(env).tap { Dummy.session_skipped = session_options[:skip] }
    }
  end
end

class DummyIntegrationTest < ActionDispatch::IntegrationTest
  include PostcoMcpResource::TestHelpers

  self.app = Dummy::APP

  def before_setup
    super
    Dummy.reset!
  end

  private

  # As an app's test would write it, so the README's example is proven here.
  def mcp_request(token:, params: {}, query: nil, body: nil, content_type: nil, path: "/internal/v1/mcp/shop")
    headers = { "Authorization" => ("Bearer #{token}" if token), "Content-Type" => content_type }.compact
    env = body ? { "RAW_POST_DATA" => body, "CONTENT_LENGTH" => body.bytesize.to_s } : {}
    get(query ? "#{path}?#{query}" : path, params:, headers:, env:)
    [response.status, response.parsed_body, response.headers]
  end
end
