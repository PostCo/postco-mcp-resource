# frozen_string_literal: true

module PostcoMcpResource
  # The shop comes from the token alone. A request naming one, at any depth, is refused outright
  # rather than ignored, so a caller learns the field does nothing.
  module TenantGuard
    FORBIDDEN_KEYS = [
      "shop",
      "shop_id",
      "shop_domain",
      "shop_url_name",
      "retailer",
      "retailer_id",
      "tenant",
      "tenant_id",
      "store",
      "store_id",
      "account",
      "account_id",
    ].freeze

    module_function

    def check!(*sources)
      offending = sources.flat_map { |source| forbidden_keys_in(plain(source)) }
      return if offending.empty?

      raise InvalidArgumentError,
        "This API does not accept #{offending.uniq.sort.join(", ")}. The retailer is determined by the credential."
    end

    def forbidden_keys_in(value)
      case value
      when Hash
        value.flat_map do |key, nested|
          found = FORBIDDEN_KEYS.include?(key.to_s.downcase) ? [key.to_s] : []
          found + forbidden_keys_in(plain(nested))
        end
      when Array
        value.flat_map { |element| forbidden_keys_in(plain(element)) }
      else
        []
      end
    end

    def plain(value)
      value.respond_to?(:to_unsafe_h) ? value.to_unsafe_h : value
    end
  end
end
