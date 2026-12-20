import { afterEach, describe, expect, it, vi } from "vitest";

const { load } = vi.hoisted(() => ({ load: vi.fn() }));
vi.mock("node:module", () => ({ createRequire: () => load }));

import { abiVersion } from "../src/native-client.js";

const originalPlatform = Object.getOwnPropertyDescriptor(process, "platform")!;
const originalArch = Object.getOwnPropertyDescriptor(process, "arch")!;

afterEach(() => {
  Object.defineProperty(process, "platform", originalPlatform);
  Object.defineProperty(process, "arch", originalArch);
  load.mockReset();
});

describe("native addon loader diagnostics", () => {
  it("reports both loader errors for a supported platform", () => {
    Object.defineProperty(process, "platform", { value: "linux", configurable: true });
    Object.defineProperty(process, "arch", { value: "x64", configurable: true });
    load.mockImplementationOnce(() => {
      throw new Error("local failure");
    });
    load.mockImplementationOnce(() => {
      throw new Error("package failure");
    });
    expect(() => abiVersion()).toThrow(
      /Package error: package failure.*Local error: local failure/,
    );
  });

  it("reports the local loader error for an unsupported platform", () => {
    Object.defineProperty(process, "platform", { value: "unsupported", configurable: true });
    load.mockImplementationOnce(() => {
      throw new Error("local failure");
    });
    expect(() => abiVersion()).toThrow(/unsupported native platform.*Local error: local failure/);
  });
});
