# Contributing Guidelines

Thank you for your interest in contributing to **ContinuityChain**!

## How to Contribute

1. Fork the repository.
2. Clone your fork:
   ```bash
   git clone https://github.com/<your-username>/continuitychain.git
   cd continuitychain
   ```
3. Create a new branch:
   ```bash
   git checkout -b feat/your-feature-name
   ```
4. Make your changes (install dependencies first with `npm install`).
5. Test your changes:
   ```bash
   npm run lint
   npm test
   npm run build
   ```
6. Commit your changes with a clear, descriptive commit message.
7. Open a Pull Request explaining what changed and why.

## Code Guidelines

- Write clean, readable TypeScript with strict typing (`tsc --noEmit` must pass).
- Follow existing coding conventions and modular architecture under `src/continuitychain/`.
- Add comments where cryptographic, protocol, or non-obvious logic requires context.
- Never commit secrets, API keys, `.env`, or populated `firebase-applet-config.json` files.
- Update documentation (`README.md`, `FAQ.md`, or `packages/sdk/README.md`) when behavior or APIs change.
- Run the test suite (`npm test`) and add unit tests in `tests/` for new features or bug fixes before submitting changes.

## Reporting Issues

Use GitHub Issues and the [Bug Report Template](./.github/ISSUE_TEMPLATE/bug_report.md) to report bugs or suggest features. Please include reproducible steps, expected vs. actual behavior, and environment details.

Thank you for helping improve **ContinuityChain**!
