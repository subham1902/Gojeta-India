"""Execution plane (G-ADR-005, G-ADR-012): workers and job protocol. Must never import
gojeta.control_plane or gojeta.api; workers receive only narrowly scoped signed jobs."""
