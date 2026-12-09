# frozen_string_literal: true

module PostcoMcpResource
  # One audit event per tool call, with the same keys in every app. Arguments are recorded;
  # response values are not. Where the event goes is the app's choice, through `audit_hook`.
  module Audit
    module_function

    def record(claims:, operation:, arguments:, duration_ms:, correlation_id: nil, error: nil, **extra)
      hook = PostcoMcpResource.config.audit_hook
      return if hook.nil?

      hook.call(
        {
          event: "mcp.resource.call",
          correlation_id: correlation_id,
          tenant_id: claims&.tid,
          shop_domain: claims&.shop_domain,
          subject: claims&.sub,
          subject_type: claims&.subject_type,
          client: claims&.cid,
          grant_id: claims&.gid,
          token_id: claims&.jti,
          operation: operation,
          arguments: arguments,
          duration_ms: duration_ms,
          outcome: outcome_for(error),
          **extra,
        }.compact,
      )
    end

    def outcome_for(error)
      case error
      when nil then "success"
      when Error then error.code
      else "internal_error"
      end
    end
  end
end
