"""FAKE adapters for local development and tests. NEVER shipped to production.

The production image is built without this package (`--build-arg INCLUDE_FAKES=false`), and
`app.wiring` refuses to start in production with any fake adapter (decision Q13).
"""
