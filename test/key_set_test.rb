# frozen_string_literal: true

require "test_helper"

class KeySetTest < Minitest::Test
  include ServesHttp

  def setup
    @now = 0.0
    @old_key = OpenSSL::PKey::EC.generate("prime256v1")
    @new_key = OpenSSL::PKey::EC.generate("prime256v1")
    @documents = [jwks([@old_key, "old"])]
    @fetches = 0
  end

  def test_fetches_once_and_reuses_the_keys
    keys = key_set

    3.times { assert(keys.key_for("old")) }
    assert_equal(1, @fetches)
  end

  def test_refetches_once_for_an_unknown_kid_after_rotation
    keys = key_set
    keys.key_for("old")
    @documents = [jwks([@new_key, "new"])]
    @now += 31

    assert_equal(@new_key.public_to_pem, keys.key_for("new").public_to_pem)
    assert_equal(2, @fetches)
  end

  def test_spaces_out_refetches_for_unknown_kids
    keys = key_set
    keys.key_for("old")

    5.times { assert_nil(keys.key_for("forged")) }
    assert_equal(1, @fetches)

    @now += 31
    assert_nil(keys.key_for("forged"))
    assert_equal(2, @fetches)
  end

  def test_refetches_after_the_cache_expires
    keys = key_set
    keys.key_for("old")
    @now += 601

    keys.key_for("old")
    assert_equal(2, @fetches)
  end

  def test_keeps_the_cached_keys_when_a_refetch_fails
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]
    @now += 601

    assert(keys.key_for("old"))
  end

  def test_raises_when_no_keys_were_ever_fetched
    @documents = [:fail]
    keys = key_set

    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(1, @fetches)
    assert_kind_of(SocketError, error.cause)
    assert_predicate(error, :fetched?)
  end

  def test_without_keys_a_spaced_out_call_carries_the_last_failure_but_is_not_the_one_that_fetched
    @documents = [:fail]
    keys = key_set
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }

    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(1, @fetches)
    assert_kind_of(SocketError, error.cause)
    refute_predicate(error, :fetched?)
  end

  def test_with_keys_an_unknown_kid_whose_refetch_fails_is_unavailable
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]
    @now += 31

    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("new") }
    assert_equal(2, @fetches)
    assert_kind_of(SocketError, error.cause)
    assert_predicate(error, :fetched?)
  end

  def test_with_keys_an_unknown_kid_is_nil_when_the_refetch_succeeds_without_it
    keys = key_set
    keys.key_for("old")
    @now += 31

    assert_nil(keys.key_for("new"))
    assert_equal(2, @fetches)
  end

  def test_a_document_with_symbol_keys_is_a_failure_that_names_the_shape
    @documents = [{ keys: [JWT::JWK.new(@old_key, kid: "old").export] }]
    keys = key_set

    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_match(/"keys" array/, error.cause.message)
  end

  def test_a_document_without_a_usable_key_is_a_failure_that_names_the_shape
    rsa = OpenSSL::PKey::RSA.generate(2048)
    @documents = [wire(keys: [JWT::JWK.new(rsa, kid: "rsa").export])]
    keys = key_set

    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("rsa") }
    assert_match(/ES256/, error.cause.message)
  end

  def test_a_successful_fetch_clears_the_stored_failure
    @documents = [:fail]
    keys = key_set(max_age: 100)
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    @documents = [jwks([@old_key, "old"])]
    @now += 2
    assert(keys.key_for("old"))

    @now += 601
    release = Queue.new
    @release = release
    @documents = [:block]
    fetching = Thread.new { keys.key_for("old") }
    Thread.pass until @fetches == 3

    assert(keys.key_for("old"), "an old failure dropped keys the last refresh fetched")
    release << true
    fetching.join
  end

  def test_cached_keys_are_dropped_past_the_maximum_age_while_refreshes_fail
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]

    @now += 3600
    assert(keys.key_for("old"))

    @now += 31
    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_predicate(error, :fetched?)
    assert_kind_of(SocketError, error.cause)
  end

  def test_cached_keys_past_the_maximum_age_are_kept_while_the_last_refresh_succeeded
    keys = key_set
    keys.key_for("old")
    @now += 3601
    release = Queue.new
    @release = release
    @documents = [:block]
    fetching = Thread.new { keys.key_for("old") }
    Thread.pass until @fetches == 2

    assert(keys.key_for("old"))
    release << true
    fetching.join
  end

  def test_a_failed_refresh_with_a_known_kid_serves_the_key_and_yields_the_failure_once_per_attempt
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]
    failures = []
    @now += 601

    assert(keys.key_for("old") { |failure| failures << failure })
    @now += 10
    assert(keys.key_for("old") { |failure| failures << failure })
    assert_equal(1, failures.size)
    assert_predicate(failures.first, :fetched?)
    assert_kind_of(SocketError, failures.first.cause)

    @now += 30
    assert(keys.key_for("old") { |failure| failures << failure })
    assert_equal(2, failures.size)
  end

  def test_an_unknown_kid_whose_refetch_fails_raises_without_yielding
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]
    @now += 31
    failures = []

    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("new") { |failure| failures << failure } }
    assert_empty(failures)
  end

  def test_after_keys_are_dropped_fetches_are_spaced_by_the_refetch_interval
    keys = key_set
    keys.key_for("old")
    @documents = [:fail]
    @now += 3600
    keys.key_for("old")
    @now += 31
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(3, @fetches)

    @now += 2
    error = assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    refute_predicate(error, :fetched?)
    assert_equal(3, @fetches)

    @now += 28
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(4, @fetches)
  end

  def test_the_maximum_age_can_be_set
    keys = key_set(max_age: 60, ttl: 10)
    keys.key_for("old")
    @documents = [:fail]
    @now += 31
    assert(keys.key_for("old"))
    @now += 30

    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
  end

  def test_before_the_first_success_refuses_without_fetching_until_two_seconds_pass
    @documents = [:fail]
    keys = key_set
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    @documents = [jwks([@old_key, "old"])]

    @now += 1.9
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(1, @fetches)

    @now += 0.1
    assert(keys.key_for("old"))
    assert_equal(2, @fetches)
  end

  def test_before_the_first_success_refuses_at_once_while_another_request_fetches
    release = Queue.new
    @documents = [:block]
    @release = release
    keys = key_set
    fetching = Thread.new { keys.key_for("old") }
    Thread.pass until @fetches == 1

    @now += 5
    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { keys.key_for("old") }
    assert_equal(1, @fetches)

    release << true
    assert(fetching.value)
  end

  def test_once_keys_exist_the_normal_spacing_applies
    keys = key_set
    keys.key_for("old")

    @now += 2
    assert_nil(keys.key_for("forged"))
    assert_equal(1, @fetches)
  end

  def test_keeps_the_cached_keys_when_a_refetch_has_no_usable_key
    keys = key_set
    keys.key_for("old")
    broken = wire(JWT::JWK.new(@new_key, kid: "broken").export.merge(x: "AAAA"))

    [{}, nil, "keys", { "keys" => [] }, { "keys" => [broken] }].each do |document|
      @documents = [document]
      @now += 31

      assert(keys.key_for("old"), "lost the cached key after #{document.inspect}")
    end
  end

  def test_answers_from_the_cache_while_another_request_fetches
    keys = key_set
    keys.key_for("old")
    release = Queue.new
    @documents = [:block]
    @release = release
    @now += 601
    fetching = Thread.new { keys.key_for("old") }
    Thread.pass until @fetches == 2

    assert(keys.key_for("old"))
    release << true
    fetching.join
  end

  def test_ignores_keys_that_are_not_es256
    rsa = OpenSSL::PKey::RSA.generate(2048)
    @documents = [wire(keys: [JWT::JWK.new(rsa, kid: "rsa").export, JWT::JWK.new(@old_key, kid: "old").export])]

    keys = key_set
    assert_nil(keys.key_for("rsa"))
    assert(keys.key_for("old"))
  end

  def test_http_fetcher_reads_a_jwks_document
    url = "#{serve("200 OK", JSON.generate(jwks([@old_key, "old"])))}/oauth/jwks"

    assert_equal("old", PostcoMcpResource::KeySet.http_fetcher(url).call["keys"].first["kid"])
  end

  def test_http_fetcher_refuses_plain_http_outside_this_machine
    assert_raises(ArgumentError) { PostcoMcpResource::KeySet.http_fetcher("http://tapir.example/oauth/jwks") }
  end

  def test_http_fetcher_refuses_a_non_success_response
    url = "#{serve("500 Internal Server Error", "{}")}/oauth/jwks"

    assert_raises(PostcoMcpResource::KeySet::UnavailableError) { PostcoMcpResource::KeySet.http_fetcher(url).call }
  end

  private

  def key_set(**options)
    PostcoMcpResource::KeySet.new(
      **options,
      fetcher: lambda {
        @fetches += 1
        document = @documents.first
        raise SocketError, "unreachable" if document == :fail
        return @release.pop && jwks([@old_key, "old"]) if document == :block

        document
      },
      clock: -> { @now },
    )
  end

  def wire(document)
    JSON.parse(JSON.generate(document))
  end

  def jwks(*pairs)
    wire(keys: pairs.map { |key, kid| JWT::JWK.new(key, kid: kid).export })
  end
end
