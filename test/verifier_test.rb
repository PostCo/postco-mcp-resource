# frozen_string_literal: true

require "test_helper"

class VerifierTest < Minitest::Test
  include PostcoMcpResource::TestHelpers
  include ServesHttp

  def setup
    @verifier = PostcoMcpResource::TestHelpers.verifier(audience: AUDIENCE)
  end

  def test_returns_the_claims_of_a_valid_token
    claims = @verifier.verify(token(tid: "42"))

    assert_equal("42", claims.tid)
    assert_equal("acme.myshopify.com", claims.shop_domain)
    assert_equal([SCOPE], claims.scopes)
    assert_equal("user:1", claims.sub)
    assert_equal("user", claims.subject_type)
    assert_equal("1", claims.gid)
    assert_equal(1, claims.ver)
  end

  def test_test_jwks_is_shaped_as_it_arrives_over_http
    jwks = PostcoMcpResource::TestHelpers.jwks

    assert_equal(JSON.parse(JSON.generate(jwks)), jwks)
    assert_equal(PostcoMcpResource::TestHelpers::KEY_ID, jwks["keys"].first["kid"])
  end

  def test_refuses_a_missing_token
    assert_refused("No credential was presented.", nil)
    assert_refused("No credential was presented.", "  ")
  end

  def test_refuses_garbage
    assert_refused("The credential presented is not a valid token.", "not-a-token")
    assert_refused("The credential presented is not a valid token.", "a.b.c")
    assert_refused("The credential presented is not a valid token.", "..")
  end

  def test_refuses_a_header_that_is_not_an_object
    ["[]", "null", "1", "true", '"ES256"'].each do |header|
      encoded = [header, "{}"].map { |part| Base64.urlsafe_encode64(part, padding: false) }.join(".")

      assert_refused("The credential presented is not a valid token.", "#{encoded}.signature")
    end
  end

  def test_refuses_an_expired_token
    now = Time.now.to_i

    assert_refused("The credential presented has expired.", token(iat: now - 600, exp: now - 540))
  end

  def test_accepts_a_token_just_past_expiry_within_the_leeway
    now = Time.now.to_i

    assert(@verifier.verify(token(iat: now - 65, exp: now - 5)))
  end

  def test_accepts_a_token_issued_slightly_in_the_future_within_the_leeway
    assert(@verifier.verify(token(iat: Time.now.to_i + 5)))
  end

  def test_refuses_a_token_issued_in_the_future_beyond_the_leeway
    assert_refused("The credential presented is not a valid token.", token(iat: Time.now.to_i + 15))
  end

  def test_refuses_another_audience
    assert_refused("The credential presented was not issued for this API.", token(aud: "analytics-api"))
  end

  def test_refuses_another_issuer
    assert_refused(
      "The credential presented was not issued by this authorization server.",
      token(iss: "https://evil.test"),
    )
  end

  def test_refuses_an_unknown_key
    other_key = OpenSSL::PKey::EC.generate("prime256v1")

    assert_refused("The credential presented does not verify.", token(signing_key: other_key, kid: "unknown"))
  end

  def test_refuses_a_known_kid_signed_by_another_key
    other_key = OpenSSL::PKey::EC.generate("prime256v1")

    assert_refused("The credential presented does not verify.", token(signing_key: other_key))
  end

  def test_refuses_a_token_without_a_kid
    assert_refused("The credential presented does not verify.", token(kid: nil))
  end

  def test_refuses_hs256_signed_with_any_secret
    assert_refused(
      "The credential presented does not verify.",
      token(signing_key: PostcoMcpResource::TestHelpers.jwks.to_s, algorithm: "HS256"),
    )
  end

  # CVE-2026-45363: jwt before 2.10.3 accepts HS256 signed with an empty key.
  def test_refuses_hs256_signed_with_an_empty_key
    header = { alg: "HS256", kid: PostcoMcpResource::TestHelpers::KEY_ID }
    now = Time.now.to_i
    payload = {
      iss: ISSUER, aud: AUDIENCE, sub: "user:1", tid: "1", shop_domain: "acme.myshopify.com", gid: "1",
      jti: "forged", ver: 1, iat: now, exp: now + 60,
    }
    signing_input = [header, payload].map { |part| Base64.urlsafe_encode64(JSON.generate(part), padding: false) }.join(".")
    signature = Base64.urlsafe_encode64(OpenSSL::HMAC.digest("SHA256", "", signing_input), padding: false)

    assert_refused("The credential presented does not verify.", "#{signing_input}.#{signature}")
  end

  def test_refuses_an_unsigned_token
    unsigned = JWT.encode({ aud: AUDIENCE, iss: ISSUER }, nil, "none", { kid: PostcoMcpResource::TestHelpers::KEY_ID })

    assert_refused("The credential presented does not verify.", unsigned)
  end

  def test_refuses_an_unsupported_version
    assert_refused("The credential presented is in a format this API does not accept.", token(ver: 2))
    assert_refused("The credential presented is in a format this API does not accept.", token(ver: "1"))
    assert_refused("The credential presented is in a format this API does not accept.", token(ver: nil))
  end

  def test_refuses_a_token_missing_a_required_claim
    ["tid", "shop_domain", "sub", "gid", "jti", "exp", "iat"].each do |claim|
      assert_refused("The credential presented is not a valid token.", token(claim.to_sym => nil))
    end
  end

  def test_refuses_a_blank_shop_domain
    assert_refused("The credential presented is not a valid token.", token(shop_domain: ""))
  end

  def test_refuses_a_token_for_several_audiences_even_with_this_one
    assert_refused("The credential presented was not issued for this API.", token(aud: [AUDIENCE, "loyalty-api"]))
    assert_refused("The credential presented was not issued for this API.", token(aud: [AUDIENCE]))
  end

  def test_refuses_a_tenant_or_shop_domain_that_is_not_a_string
    assert_refused("The credential presented is not a valid token.", token(tid: 7))
    assert_refused("The credential presented is not a valid token.", token(shop_domain: 5))
    assert_refused("The credential presented is not a valid token.", token(tid: ["7"]))
  end

  def test_unavailable_keys_become_service_unavailable_with_the_key_failure_as_cause
    verifier = PostcoMcpResource::Verifier.new(
      issuer: ISSUER,
      audience: AUDIENCE,
      keys: PostcoMcpResource::KeySet.new(fetcher: -> { raise SocketError, "down" }),
    )

    error = assert_raises(PostcoMcpResource::ServiceUnavailableError) { verifier.verify(token) }
    assert_equal(503, error.http_status)
    assert_kind_of(PostcoMcpResource::KeySet::UnavailableError, error.cause)
    assert_kind_of(SocketError, error.cause.cause)
  end

  def test_yields_a_failed_key_refresh_while_the_cached_key_still_verifies
    now = 0
    fail_fetch = false
    keys = PostcoMcpResource::KeySet.new(
      fetcher: -> { fail_fetch ? raise(SocketError, "down") : PostcoMcpResource::TestHelpers.jwks },
      clock: -> { now },
    )
    verifier = PostcoMcpResource::Verifier.new(issuer: ISSUER, audience: AUDIENCE, keys:)
    verifier.verify(token)
    fail_fetch = true
    now += 601
    failures = []

    assert(verifier.verify(token) { |failure| failures << failure })
    assert_equal([SocketError], failures.map { |failure| failure.cause.class })
  end

  def test_refuses_to_build_a_verifier_without_an_issuer_or_audience
    keys = PostcoMcpResource::KeySet.new(fetcher: PostcoMcpResource::TestHelpers.key_fetcher)

    [nil, "", "  "].each do |blank|
      assert_raises(ArgumentError) { PostcoMcpResource::Verifier.new(issuer: blank, audience: AUDIENCE, keys:) }
      assert_raises(ArgumentError) { PostcoMcpResource::Verifier.new(issuer: ISSUER, audience: blank, keys:) }
    end
  end

  def test_exposes_its_audience
    assert_equal(AUDIENCE, @verifier.audience)
  end

  def test_remote_fetches_the_issuers_jwks_and_ignores_spaces_and_a_trailing_slash
    issuer = serve("200 OK", JSON.generate(PostcoMcpResource::TestHelpers.jwks))
    verifier = PostcoMcpResource::Verifier.remote(issuer: " #{issuer}/ ", audience: AUDIENCE)

    assert_equal("acme.myshopify.com", verifier.verify(token(iss: issuer)).shop_domain)
  end

  def test_remote_refuses_a_blank_issuer
    [nil, "", " / "].each do |blank|
      assert_raises(ArgumentError) { PostcoMcpResource::Verifier.remote(issuer: blank, audience: AUDIENCE) }
    end
  end

  def test_remote_refuses_an_issuer_that_is_not_a_url_or_has_no_host
    ["https://", "https:// bad host", "not a url", "issuer.test"].each do |issuer|
      error = assert_raises(ArgumentError, issuer) { PostcoMcpResource::Verifier.remote(issuer:, audience: AUDIENCE) }
      assert_match("issuer", error.message)
    end
  end

  def test_remote_refuses_plain_http_outside_this_machine
    assert_raises(ArgumentError) { PostcoMcpResource::Verifier.remote(issuer: "http://issuer.test", audience: AUDIENCE) }
  end

  def test_test_tokens_take_their_audience_and_any_claim_as_an_override
    other = mcp_token_for(audience: "loyalty-api", shop_domain: "acme.myshopify.com", scopes: [])

    assert_equal("acme.myshopify.com", PostcoMcpResource::TestHelpers.verifier(audience: "loyalty-api").verify(other).shop_domain)
    assert_refused("The credential presented was not issued for this API.", other)
    assert_refused("The credential presented was not issued by this authorization server.", token(iss: "https://other.test"))
  end

  private

  def token(**overrides)
    mcp_token_for(**{ audience: AUDIENCE, shop_domain: "acme.myshopify.com", scopes: [SCOPE] }.merge(overrides))
  end

  def assert_refused(message, token)
    error = assert_raises(PostcoMcpResource::ConnectionNotFoundError) { @verifier.verify(token) }
    assert_equal(message, error.message)
    assert_equal(401, error.http_status)
    assert_equal("connection_not_found", error.code)
  end
end
