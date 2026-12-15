# frozen_string_literal: true

require "base64"
require "json"
require "jwt"
require "uri"

module PostcoMcpResource
  # Checks the 60-second token the Worker exchanges for on each tool call (RFC 8693). Cryptography
  # and claims only: no database, so revocation is only as fresh as the token's expiry.
  class Verifier
    ALGORITHM = "ES256"
    SUPPORTED_VERSION = 1
    REQUIRED_CLAIMS = ["tid", "shop_domain", "sub", "gid", "jti"].freeze
    STRING_CLAIMS = ["tid", "shop_domain"].freeze

    REJECTIONS = {
      missing: "No credential was presented.",
      expired: "The credential presented has expired.",
      wrong_audience: "The credential presented was not issued for this API.",
      wrong_issuer: "The credential presented was not issued by this authorization server.",
      bad_signature: "The credential presented does not verify.",
      malformed: "The credential presented is not a valid token.",
      unsupported_version: "The credential presented is in a format this API does not accept.",
    }.freeze

    # For an app outside Tapir: fetches `<issuer>/oauth/jwks` over https. Spaces and a trailing
    # slash are removed from the issuer, as Tapir removes them before minting.
    def self.remote(issuer:, audience:)
      issuer = issuer.to_s.strip.delete_suffix("/")
      raise ArgumentError, "PostcoMcpResource::Verifier needs an issuer" if issuer.empty?

      check_issuer_url!(issuer)
      new(issuer:, audience:, keys: KeySet.new(fetcher: KeySet.http_fetcher("#{issuer}/oauth/jwks")))
    end

    def self.check_issuer_url!(issuer)
      uri = URI.parse(issuer)
      return if %w[http https].include?(uri.scheme) && !uri.host.to_s.empty?

      raise ArgumentError, "PostcoMcpResource::Verifier issuer must be an https URL with a host: #{issuer.inspect}"
    rescue URI::InvalidURIError
      raise ArgumentError, "PostcoMcpResource::Verifier issuer is not a URL: #{issuer.inspect}"
    end
    private_class_method :check_issuer_url!

    attr_reader :audience

    def initialize(issuer:, audience:, keys:, leeway: 10)
      { issuer:, audience: }.each do |name, value|
        raise ArgumentError, "PostcoMcpResource::Verifier needs an #{name}" unless value.is_a?(String) && !value.strip.empty?
      end

      @issuer = issuer
      @audience = audience
      @keys = keys
      @leeway = leeway
    end

    # Yields a key refresh failure that did not stop the token from being checked, for reporting.
    def verify(token, &on_key_failure)
      reject(:missing) if token.nil? || token.strip.empty?

      payload = decode(token, &on_key_failure)
      reject(:wrong_audience) unless payload["aud"] == @audience
      reject(:malformed) unless issued_in_the_past?(payload["iat"])
      reject(:unsupported_version) unless payload["ver"] == SUPPORTED_VERSION
      reject(:malformed) unless REQUIRED_CLAIMS.all? { |claim| present?(payload[claim]) }
      reject(:malformed) unless STRING_CLAIMS.all? { |claim| payload[claim].is_a?(String) }

      Claims.from_payload(payload)
    end

    private

    def decode(token, &)
      key = signing_key(token, &)
      payload, = JWT.decode(
        token,
        key,
        true,
        algorithm: ALGORITHM,
        iss: @issuer,
        verify_iss: true,
        aud: @audience,
        verify_aud: true,
        leeway: @leeway,
        required_claims: ["exp", "iat"],
      )
      payload
    rescue JWT::ExpiredSignature
      reject(:expired)
    rescue JWT::InvalidAudError
      reject(:wrong_audience)
    rescue JWT::InvalidIssuerError
      reject(:wrong_issuer)
    rescue JWT::VerificationError, JWT::IncorrectAlgorithm
      reject(:bad_signature)
    rescue JWT::DecodeError
      reject(:malformed)
    end

    def signing_key(token, &)
      header = header_of(token)
      reject(:malformed) unless header.is_a?(Hash)
      reject(:bad_signature) unless header["alg"] == ALGORITHM
      kid = header["kid"]
      reject(:bad_signature) unless kid.is_a?(String)

      @keys.key_for(kid, &) || reject(:bad_signature)
    rescue KeySet::UnavailableError
      raise ServiceUnavailableError, "Credentials cannot be checked right now."
    end

    # Read the way jwt 3's EncodedToken#header reads it, which jwt 2 does not have. JWT.decode parses
    # the header again and verifies the token in full.
    def header_of(token)
      JSON.parse(Base64.urlsafe_decode64(token.split(".").first.to_s))
    rescue ArgumentError, JSON::ParserError
      reject(:malformed)
    end

    # jwt 3.2 checks `iat` with no leeway at all, and 3.3 only when it is passed in another form.
    def issued_in_the_past?(iat)
      iat.is_a?(Numeric) && iat <= Time.now.to_i + @leeway
    end

    def present?(value)
      !value.nil? && !value.to_s.strip.empty?
    end

    def reject(reason)
      raise ConnectionNotFoundError, REJECTIONS.fetch(reason)
    end
  end
end
