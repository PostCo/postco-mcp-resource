# frozen_string_literal: true

require "action_controller"
require "active_support/concern"
require "active_support/core_ext/object/blank"
require "active_support/json"
require "active_support/notifications"
require "postco_mcp_resource"

module PostcoMcpResource
  # The base controller names its product with `mcp_product` and defines mcp_verifier (nil answers
  # 503), find_mcp_shop(claims) (nil answers 403) and mcp_tenant_id(shop) (the stored Tapir shop id,
  # or :unchecked). Each controller under it declares `requires_mcp_scope`.
  module Controller
    extend ActiveSupport::Concern

    class MissingScopeError < StandardError; end
    class MissingHookError < StandardError; end

    REQUIRED_HOOKS = [:mcp_verifier, :find_mcp_shop, :mcp_tenant_id].freeze
    ROUTING_KEYS = ["controller", "action", "format"].freeze
    AUDIT_NOTIFICATION = "mcp_audit.postco_mcp_resource"
    REPORT_SOURCE = "postco_mcp_resource"

    UNREADABLE_ARGUMENTS_MESSAGE = "The request's arguments could not be read."
    UNREADABLE_BODY_MESSAGE = "The request body is not valid JSON."
    TENANT_MISMATCH_MESSAGE = "The credential presented does not match this store."

    UNREADABLE_ARGUMENTS = [
      ActionController::BadRequest,
      ActionDispatch::Http::MimeNegotiation::InvalidType,
    ].freeze

    included do
      class_attribute :mcp_product_name, instance_accessor: false, instance_predicate: false

      wrap_parameters false

      # Declared first so it is checked last.
      rescue_from StandardError, with: :render_mcp_internal_error
      rescue_from(*UNREADABLE_ARGUMENTS, with: :render_mcp_unreadable_arguments)
      rescue_from ActionDispatch::Http::Parameters::ParseError, with: :render_mcp_unreadable_body
      rescue_from ActionController::ParameterMissing, with: :render_mcp_missing_parameter
      rescue_from PostcoMcpResource::Error, with: :render_mcp_error

      before_action :authenticate_mcp_call
    end

    class_methods do
      def mcp_product(name)
        self.mcp_product_name = name
      end

      def requires_mcp_scope(scope)
        @mcp_scope = scope
      end

      # Each controller's own: a scope declared on a parent does not cover a subclass.
      def mcp_scope
        @mcp_scope
      end

      def mcp_missing_hooks
        missing = REQUIRED_HOOKS.reject { |hook| method_defined?(hook) || private_method_defined?(hook) }
        mcp_product_name.blank? ? [:mcp_product, *missing] : missing
      end

      def mcp_hooks_present?
        @mcp_hooks_present ||= mcp_missing_hooks.empty?
      end
    end

    private

    attr_reader :mcp_claims, :current_shop

    def process_action(*)
      started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      response.set_header("Cache-Control", "no-store")
      request.session_options[:skip] = true
      super
    rescue *UNREADABLE_ARGUMENTS
      render_mcp_unreadable_arguments
    rescue Exception => e # Any exception, so the audit never records an escaping one as a success.
      @mcp_error ||= e
      raise
    ensure
      deliver_mcp_audit(started_at)
    end

    def authenticate_mcp_call
      check_mcp_hooks!
      scope = self.class.mcp_scope
      raise MissingScopeError, "#{self.class.name} must call requires_mcp_scope" if scope.blank?

      verifier = mcp_verifier
      raise ServiceUnavailableError, unavailable_message if verifier.nil?

      @mcp_claims = verify_mcp_token(verifier)
      mcp_claims.require_scope!(scope)
      check_no_shop_in_arguments!
      shop = find_mcp_shop(mcp_claims)
      raise RetailerInactiveError, "This store doesn't use #{mcp_product_label}." unless shop

      check_mcp_tenant!(shop)
      @current_shop = shop
    end

    def check_mcp_hooks!
      return if self.class.mcp_hooks_present?

      raise MissingHookError, "#{self.class.name} must define #{self.class.mcp_missing_hooks.join(", ")}"
    end

    def verify_mcp_token(verifier)
      verifier.verify(mcp_bearer_token) { |key_failure| report_mcp_failure(key_failure, mcp_error_context) }
    rescue ServiceUnavailableError => e
      key_failure = e.cause
      if key_failure.is_a?(KeySet::UnavailableError) && key_failure.fetched?
        report_mcp_failure(key_failure, mcp_error_context)
      end
      raise ServiceUnavailableError, unavailable_message
    end

    def mcp_bearer_token
      scheme, token = request.authorization.to_s.split(" ", 2)
      token.to_s.strip.presence if scheme&.casecmp?("Bearer")
    end

    # Three sources, never merged: a merge lets one source's value hide a key nested in another's.
    def check_no_shop_in_arguments!
      TenantGuard.check!(
        request.path_parameters.stringify_keys.except(*ROUTING_KEYS),
        request.query_parameters,
        request.request_parameters,
      )
    end

    def check_mcp_tenant!(shop)
      stored = mcp_tenant_id(shop)
      return if stored == :unchecked
      return if !stored.nil? && stored.to_s == mcp_claims.tid

      raise ConnectionNotFoundError, TENANT_MISMATCH_MESSAGE
    end

    def mcp_operation
      "#{controller_path}##{action_name}"
    end

    def mcp_audit(event)
      logger&.info(event.to_json)
    end

    def report_mcp_error(error, context)
      ActiveSupport.error_reporter.report(error, handled: true, severity: :error, context:, source: REPORT_SOURCE)
      logger&.error("[#{REPORT_SOURCE}] #{mcp_cause_chain(error)} #{context.to_json} #{mcp_root_backtrace(error)}")
    end

    def append_info_to_payload(payload)
      super
      return if current_shop.nil?

      payload[:shop_domain] = mcp_claims.shop_domain
      payload[:shop_id] = current_shop.id if current_shop.respond_to?(:id)
    end

    def render_mcp_error(error)
      @mcp_error = error
      self.status = error.http_status
      self.content_type = "application/json"
      self.response_body = error.body(correlation_id: request.request_id).to_json
    end

    def render_mcp_internal_error(error)
      report_mcp_failure(error, mcp_error_context(with_claims: true))
      render_mcp_error(InternalError.new("#{mcp_product_label} hit an unexpected error."))
    end

    def render_mcp_unreadable_arguments(_error = nil)
      @mcp_arguments_unreadable = true
      render_mcp_error(InvalidArgumentError.new(UNREADABLE_ARGUMENTS_MESSAGE))
    end

    def render_mcp_unreadable_body(_error)
      render_mcp_error(InvalidArgumentError.new(UNREADABLE_BODY_MESSAGE))
    end

    def render_mcp_missing_parameter(error)
      render_mcp_error(InvalidArgumentError.new("Missing required parameter '#{error.param}'."))
    end

    def unavailable_message
      "#{mcp_product_label} can't check credentials right now."
    end

    # Only a base controller that forgot `mcp_product` has no name, and it answers 500 to every call.
    def mcp_product_label
      self.class.mcp_product_name || "This API"
    end

    def mcp_error_context(with_claims: false)
      context = { mcp_operation:, correlation_id: request.request_id }
      return context unless with_claims && mcp_claims

      context.merge(tenant_id: mcp_claims.tid, shop_domain: mcp_claims.shop_domain)
    end

    def report_mcp_failure(error, context)
      call_mcp_sink(:report_mcp_error) { report_mcp_error(error, context) }
    end

    def deliver_mcp_audit(started_at)
      event = nil
      call_mcp_sink(:mcp_audit) do
        event = Audit.event(
          claims: mcp_claims,
          operation: mcp_operation,
          arguments: @mcp_arguments_unreadable ? {} : request.filtered_parameters.except(*ROUTING_KEYS),
          duration_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started_at) * 1000).round,
          correlation_id: request.request_id,
          error: @mcp_error,
        )
        mcp_audit(event)
      end
      return if event.nil?

      call_mcp_sink(:audit_notification) do
        ActiveSupport::Notifications.instrument(AUDIT_NOTIFICATION, event:, controller: self.class)
      end
    end

    # A sink that raises is logged and never changes the reply.
    def call_mcp_sink(name)
      yield
    rescue StandardError => e
      begin
        logger&.error("[#{REPORT_SOURCE}] #{name} raised #{mcp_cause_chain(e)}")
      rescue StandardError
        nil
      end
      nil
    end

    def mcp_cause_chain(error)
      chain = []
      while error && chain.size < 5
        chain << "#{error.class}: #{error.message}"
        error = error.cause
      end
      chain.join(" <- caused by ")
    end

    def mcp_root_backtrace(error)
      error = error.cause while error.cause
      Array(error.backtrace).first(5).join(" | ")
    end
  end
end
