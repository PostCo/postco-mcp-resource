# frozen_string_literal: true

require_relative "postco_mcp_resource/version"
require_relative "postco_mcp_resource/errors"
require_relative "postco_mcp_resource/claims"
require_relative "postco_mcp_resource/key_set"
require_relative "postco_mcp_resource/verifier"
require_relative "postco_mcp_resource/tenant_guard"
require_relative "postco_mcp_resource/audit"

module PostcoMcpResource
  autoload :Controller, "postco_mcp_resource/controller"
end
