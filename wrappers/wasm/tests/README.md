# devolutions-crypto webassembly tests

This folder contains the TypeScript unit tests for the library. You can also use them as usage examples.

## Test Framework

Tests use the **Node.js native test runner** with TypeScript support via `tsx`. This provides a modern, zero-dependency testing solution with built-in assertions.

## Build Native Library

```bash
cd ..
./wasm_build.sh
```

## Run Tests

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch
```
