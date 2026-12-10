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
  # and a fetch that fails or yields no usable key keeps them.
  class KeySet
    class UnavailableError < StandardError; end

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

    def initialize(fetcher:, ttl: 600, refetch_interval: 30, first_fetch_interval: 2,
      clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @fetcher = fetcher
      @ttl = ttl
      @refetch_interval = refetch_interval
      @first_fetch_interval = first_fetch_interval
      @clock = clock
      @state = Mutex.new
      @fetching = false
      @cache = nil
      @attempted_at = nil
    end

    def key_for(kid)
      cache = @cache
      if cache.nil?
        refresh if claim_fetch(@first_fetch_interval)
      elsif stale?(cache) || !cache.keys.key?(kid)
        refresh if claim_fetch(@refetch_interval)
      end
      raise UnavailableError, "no signing keys could be fetched" if @cache.nil?

      @cache.keys[kid]
    end

    private

    def stale?(cache)
      @clock.call - cache.fetched_at > @ttl
    end

    def claim_fetch(interval)
      @state.synchronize do
        next false if @fetching
        next false unless @attempted_at.nil? || @clock.call - @attempted_at >= interval

        @attempted_at = @clock.call
        @fetching = true
      end
    end

    def refresh
      keys = usable_keys(@fetcher.call)
      @cache = Cache.new(keys: keys, fetched_at: @clock.call) unless keys.empty?
    rescue StandardError
      nil
    ensure
      @state.synchronize { @fetching = false }
    end

    def usable_keys(document)
      entries = document.is_a?(Hash) ? Array(document["keys"]) : []
      entries.each_with_object({}) do |entry, keys|
        next unless es256?(entry) && entry["kid"].is_a?(String)

        keys[entry["kid"]] = JWT::JWK.import(entry).verify_key
      rescue StandardError
        next
      end.freeze
    end

    def es256?(entry)
      entry.is_a?(Hash) && entry["kty"] == "EC" && entry["crv"] == "P-256" && [nil, "ES256"].include?(entry["alg"])
    end
  end
end
