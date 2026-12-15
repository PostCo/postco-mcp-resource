# frozen_string_literal: true

require "test_helper"
require "open3"
require "rbconfig"

class LoadingTest < Minitest::Test
  def test_the_plain_require_resolves_the_controller_but_never_loads_test_helpers
    script = <<~RUBY
      require "postco_mcp_resource"
      print [PostcoMcpResource::Controller.name, defined?(PostcoMcpResource::TestHelpers).inspect].join(" ")
    RUBY
    output, status = Open3.capture2e(RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script)

    assert(status.success?, output)
    assert_equal("PostcoMcpResource::Controller nil", output)
  end
end
