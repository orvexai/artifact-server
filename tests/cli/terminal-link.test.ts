import {describe, expect, it} from "vitest";

import {terminalLink} from "../../src/cli/cli-oauth-client.js";

describe("authorization URL output", () => {
  const url = "https://auth.example.test/realms/r/protocol/openid-connect/auth?response_type=code&client_id=artifact-server&scope=artifactserver+offline_access";

  it("prints a terminal hyperlink whose visible text is the full URL on a TTY", () => {
    expect(terminalLink(url, {isTTY: true}, {TERM: "xterm-256color"}))
      .toBe(`\u001B]8;;${url}\u001B\\${url}\u001B]8;;\u001B\\`);
  });

  it("prints the plain URL to pipes, files and dumb terminals", () => {
    expect(terminalLink(url, {isTTY: false}, {TERM: "xterm-256color"})).toBe(url);
    expect(terminalLink(url, {}, {})).toBe(url);
    expect(terminalLink(url, {isTTY: true}, {TERM: "dumb"})).toBe(url);
  });
});
