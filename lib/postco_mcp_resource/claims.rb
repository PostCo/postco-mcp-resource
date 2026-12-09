# frozen_string_literal: true

module PostcoMcpResource
  # A verified exchanged token. `tid` is Tapir's shop id; `shop_domain` is that shop's myshopify
  # domain, which is how an app with its own database finds the shop. Neither comes from a request.
  Claims = Data.define(
    :tid,
    :shop_domain,
    :scopes,
    :sub,
    :subject_type,
    :cid,
    :gid,
    :jti,
    :ver,
    :iat,
    :exp,
  ) do
    def self.from_payload(payload)
      new(
        tid: payload["tid"],
        shop_domain: payload["shop_domain"],
        scopes: Array(payload["scp"]).map(&:to_s).freeze,
        sub: payload["sub"],
        subject_type: payload["subject_type"],
        cid: payload["cid"],
        gid: payload["gid"],
        jti: payload["jti"],
        ver: payload["ver"],
        iat: payload["iat"],
        exp: payload["exp"],
      )
    end

    def scope?(scope)
      scopes.include?(scope)
    end

    def require_scope!(scope)
      return if scope?(scope)

      raise InsufficientScopeError,
        "This connection was not granted #{scope}. Reconnect the connector and approve it to read this."
    end

    def require_any_scope!(accepted)
      return if scopes.intersect?(accepted)

      raise InsufficientScopeError,
        "This credential carries no access scope. Expected one of #{accepted.join(", ")}."
    end
  end
end
