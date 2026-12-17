"""Gojeta: API-first hybrid AI assurance platform.

Package boundaries (G-ADR-020, enforced by import-linter in CI):
- gojeta.common         shared, dependency-free utilities; imports nothing else from gojeta
- gojeta.api            HTTP layer (FastAPI); may import anything except gojeta.execution
- gojeta.control_plane  tenancy, registry, assessments, findings, evidence, reporting
- gojeta.connectors     connector contract + implementations; no orchestration
- gojeta.assurance      test library, detectors, normalisation, risk; pure domain logic
- gojeta.execution      workers and job protocol; never imports control_plane or api
"""
