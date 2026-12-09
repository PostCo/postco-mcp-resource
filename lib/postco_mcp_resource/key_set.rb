# frozen_string_literal: true

require "json"
require "net/http"
require "uri"
require "jwt"

module PostcoMcpResource
  # Tapir's public signing keys, cached. An unknown `kid` refetches once, because Tapir may have
  # rotated its key; refetches are spaced out so a stream of forged `kid`s cannot hammer Tapir.
  class KeySet
    class UnavailableError < StandardError; end

    def self.http_fetcher(url, timeout: 5)
      uri = URI(url)

      lambda do
        response = Net::HTTP.start(
          uri.host,
          uri.port,
          use_ssl: uri.scheme == "https",
          open_timeout: timeout,
          read_timeout: timeout,
        ) { |http| http.get(uri.request_uri, "accept" => "application/json") }
        raise UnavailableError, "JWKS responded #{response.code}" unless response.is_a?(Net::HTTPSuccess)

        JSON.parse(response.body)
      end
    end

    def initialize(fetcher:, ttl: 600, refetch_interval: 30, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @fetcher = fetcher
      @ttl = ttl
      @refetch_interval = refetch_interval
      @clock = clock
      @mutex = Mutex.new
      @keys = nil
      @fetched_at = nil
      @attempted_at = nil
    end

    def key_for(kid)
      @mutex.synchronize do
        refresh if (@keys.nil? || stale?) && refetch_allowed?
        refresh if lookup(kid).nil? && refetch_allowed?
        raise UnavailableError, "no signing keys could be fetched" if @keys.nil?

        lookup(kid)
      end
    end

    private

    def lookup(kid)
      @keys&.find { |jwk| jwk[:kid] == kid }&.verify_key
    end

    def stale?
      @clock.call - @fetched_at > @ttl
    end

    def refetch_allowed?
      @attempted_at.nil? || @clock.call - @attempted_at >= @refetch_interval
    end

    def refresh
      @attempted_at = @clock.call
      document = @fetcher.call
      @keys = JWT::JWK::Set.new(document).filter { |jwk| es256?(jwk) }
      @fetched_at = @attempted_at
    rescue UnavailableError, JSON::ParserError, JWT::JWKError, SystemCallError, IOError, Timeout::Error,
           Net::HTTPBadResponse, OpenSSL::SSL::SSLError, SocketError
      nil
    end

    def es256?(jwk)
      jwk[:kty] == "EC" && jwk[:crv] == "P-256" && [nil, "ES256"].include?(jwk[:alg])
    end
  end
end
