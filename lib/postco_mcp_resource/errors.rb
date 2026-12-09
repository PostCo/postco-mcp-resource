# frozen_string_literal: true

module PostcoMcpResource
  # The PostCo MCP Worker reads `error.code` from the body and hands it, with `message`, to the
  # model. The shape matches Tapir's Analytics::Internal::Error so one Worker reads every product.
  class Error < StandardError
    attr_reader :code, :http_status

    def initialize(message, code:, http_status:)
      super(message)
      @code = code
      @http_status = http_status
    end

    def body(correlation_id: nil)
      { error: { code: code, message: message, correlation_id: correlation_id }.compact }
    end
  end

  class ConnectionNotFoundError < Error
    def initialize(message)
      super(message, code: "connection_not_found", http_status: 401)
    end
  end

  class ConnectionRevokedError < Error
    def initialize(message)
      super(message, code: "connection_revoked", http_status: 401)
    end
  end

  class InsufficientScopeError < Error
    def initialize(message)
      super(message, code: "insufficient_scope", http_status: 403)
    end
  end

  class RetailerInactiveError < Error
    def initialize(message)
      super(message, code: "retailer_inactive", http_status: 403)
    end
  end

  class InvalidArgumentError < Error
    def initialize(message)
      super(message, code: "invalid_argument", http_status: 400)
    end
  end

  class NotFoundError < Error
    def initialize(message)
      super(message, code: "not_found", http_status: 404)
    end
  end

  class RateLimitedError < Error
    def initialize(message)
      super(message, code: "rate_limited", http_status: 429)
    end
  end

  class ServiceUnavailableError < Error
    def initialize(message)
      super(message, code: "service_unavailable", http_status: 503)
    end
  end

  class TimeoutError < Error
    def initialize(message)
      super(message, code: "timeout", http_status: 504)
    end
  end
end
