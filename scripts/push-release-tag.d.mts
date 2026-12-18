export declare class ReleaseTagError extends Error {}
export declare function pushReleaseTag(options: {
  name: string;
  version: string;
  npmView: (spec: string) => { status: number; stdout: string };
  git: (args: string[]) => { status: number; stdout: string };
  log?: (message: string) => void;
  sleep?: (ms: number) => Promise<void>;
}): Promise<"not-published" | "published-elsewhere" | "already-tagged" | "pushed">;
