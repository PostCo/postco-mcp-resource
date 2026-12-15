# frozen_string_literal: true

require "json"
require "net/http"
require "uri"
require "jwt"

module PostcoMcpResource
  # Tapir's public signing keys, cached. An unknown `kid` refetches once, because Tapir may have
  # rotated its key; refetches are spaced out so a stream of forged `kid`s cannot hammer Tapir.
  #
  # Once keys are cached, one request fetches while the others keep verifying with the cached keys,
  # and a failed fetch keeps them, but only up to `max_age`: past it, while the last refresh failed,
  # a key Tapir may have retired is no longer trusted and calls are unavailable until a fetch succeeds.
  class KeySet
    # `fetched?` is true only for the call that ran the failed fetch, so a failure is reported once.
    class UnavailableError < StandardError
      def initialize(message = "no signing keys could be fetched", fetched: false)
        super(message)
        @fetched = fetched
      end

      def fetched?
        @fetched
      end
    end

    LOCAL_HOSTS = ["localhost", "127.0.0.1", "::1"].freeze

    Cache = Data.define(:keys, :fetched_at)

    def self.http_fetcher(url, timeout: 5)
      uri = URI(url)
      unless uri.scheme == "https" || (uri.scheme == "http" && LOCAL_HOSTS.include?(uri.hostname))
        raise ArgumentError, "jwks_url must use https: #{url}"
      end

      lambda do
        response = Net::HTTP.start(
          uri.hostname,
          uri.port,
          use_ssl: uri.scheme == "https",
          open_timeout: timeout,
          read_timeout: timeout,
        ) { |http| http.get(uri.request_uri, "accept" => "application/json") }
        raise UnavailableError, "JWKS responded #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        JSON.parse(response.body)
      end
    end

    def initialize(fetcher:, ttl: 600, refetch_interval: 30, first_fetch_interval: 2, max_age: 3600,
      clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @fetcher = fetcher
      @ttl = ttl
      @refetch_interval = refetch_interval
      @first_fetch_interval = first_fetch_interval
      @max_age = max_age
      @clock = clock
      @state = Mutex.new
      @fetching = false
      @cache = nil
      @attempted_at = nil
      @last_failure = nil
      @had_keys = false
    end

    # Yields the failure, without changing the answer, when this call ran a refresh that failed
    # while the cached key still answers.
    def key_for(kid)
      forget_keys_past_max_age
      failure = nil
      cache = @cache
      if cache.nil?
        failure = refresh if claim_fetch(@had_keys ? @refetch_interval : @first_fetch_interval)
      elsif stale?(cache) || !cache.keys.key?(kid)
        failure = refresh if claim_fetch(@refetch_interval)
      end

      cache = @cache
      raise UnavailableError.new(fetched: !failure.nil?), cause: failure || @last_failure if cache.nil?

      key = cache.keys[kid]
      raise UnavailableError.new(fetched: true), cause: failure if key.nil? && failure

      yield unavailable(failure) if failure && block_given?
      key
    end

    private

    # Raised and rescued so the fetch failure becomes its cause.
    def unavailable(failure)
      raise UnavailableError.new("signing keys could not be refreshed", fetched: true), cause: failure
    rescue UnavailableError => e
      e
    end

    def stale?(cache)
      @clock.call - cache.fetched_at > @ttl
    end

    # Only while refreshes fail: idle keys past max_age are still Tapir's last answer.
    def forget_keys_past_max_age
      cache = @cache
      return if cache.nil? || @last_failure.nil? || @clock.call - cache.fetched_at <= @max_age

      @state.synchronize { @cache = nil if @cache.equal?(cache) }
    end

    def claim_fetch(interval)
      @state.synchronize do
        next false if @fetching
        next false unless @attempted_at.nil? || @clock.call - @attempted_at >= interval

        @attempted_at = @clock.call
        @fetching = true
      end
    end

    # Returns the failure, or nil when the fetch succeeded.
    def refresh
      @cache = Cache.new(keys: usable_keys(@fetcher.call), fetched_at: @clock.call)
      @had_keys = true
      @last_failure = nil
    rescue StandardError => e
      @last_failure = e
    ensure
      @state.synchronize { @fetching = false }
    end

    def usable_keys(document)
      entries = document["keys"] if document.is_a?(Hash)
      unless entries.is_a?(Array)
        raise UnavailableError, "JWKS document must be a Hash with a \"keys\" array, with string keys"
      end

      keys = entries.each_with_object({}) do |entry, found|
        next unless es256?(entry) && entry["kid"].is_a?(String)

        found[entry["kid"]] = JWT::JWK.import(entry).verify_key
      rescue StandardError
        next
      end
      raise UnavailableError, "JWKS has no usable ES256 P-256 key with a string kid" if keys.empty?

      keys.freeze
    end

    def es256?(entry)
      entry.is_a?(Hash) && entry["kty"] == "EC" && entry["crv"] == "P-256" && [nil, "ES256"].include?(entry["alg"])
    end
  end
end
