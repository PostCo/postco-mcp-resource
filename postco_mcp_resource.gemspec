# frozen_string_literal: true

require_relative "lib/postco_mcp_resource/version"

Gem::Specification.new do |spec|
  spec.name = "postco_mcp_resource"
  spec.version = PostcoMcpResource::VERSION
  spec.authors = ["PostCo"]
  spec.summary = "The MCP endpoint for PostCo product APIs outside Tapir, as a Rails concern."
  spec.homepage = "https://github.com/PostCo/postco-mcp-resource"
  spec.required_ruby_version = ">= 3.3"

  spec.metadata["allowed_push_host"] = "https://not-published.invalid"
  spec.metadata["rubygems_mfa_required"] = "true"

  spec.files = Dir["lib/**/*.rb", "README.md"]
  spec.require_paths = ["lib"]

  spec.add_dependency "actionpack", ">= 7.2", "< 9"
  spec.add_dependency "activesupport", ">= 7.2", "< 9"
  spec.add_dependency "base64"
  spec.add_dependency "jwt", ">= 2.7", "< 4"
end
