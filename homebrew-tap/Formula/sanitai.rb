# typed: false
# frozen_string_literal: true

# Reference Homebrew formula template.
# On every tagged release, `.github/workflows/build-release.yml` automatically
# updates version URLs and SHA-256 checksums via PR against the external
# `thepixelabs/homebrew-tap` repository (`brew install thepixelabs/tap/sanitai`).
class Sanitai < Formula
  desc "Scan local AI chat histories and configs for leaked secrets — 100% offline"
  homepage "https://sanitai.pixelabs.net"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/thepixelabs/sanitai/releases/download/v0.6.0/sanitai-0.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/thepixelabs/sanitai/releases/download/v0.6.0/sanitai-0.6.0-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/thepixelabs/sanitai/releases/download/v0.6.0/sanitai-0.6.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/thepixelabs/sanitai/releases/download/v0.6.0/sanitai-0.6.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "sanitai"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sanitai --version")
    system bin/"sanitai", "verify", "--no-sandbox"
  end
end
