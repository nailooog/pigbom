/**
 * The crawler pipeline is plain Node ESM (`.mjs`) because it runs in CI without
 * a TypeScript build step.  Tests import those modules directly; treat them as
 * untyped `any` here rather than duplicating declarations.
 */
declare module '*.mjs'
