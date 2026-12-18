export declare class ReleaseTagError extends Error {}
export declare function pushReleaseTag(options: {
  name: string;
  version: string;
  repository?: string;
  expectPublished?: boolean;
  npmView: (spec: string) => { status: number; stdout: string };
  git: (args: string[]) => { status: number; stdout: string };
  log?: (message: string) => void;
  sleep?: (ms: number) => Promise<void>;
}): Promise<"not-published" | "published-elsewhere" | "already-tagged" | "pushed">;
export declare function repositoryKey(url: unknown): string | null;
