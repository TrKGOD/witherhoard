"""Where a tool will actually run, so availability asks the right machine.

The defect this exists to fix (`docs/CAPABILITY_AUDIT.md` #15). `ToolRegistry.availability_report`
answered "is this tool installed?" with `shutil.which(definition.binary)` on the **orchestrator
host**, and `select_tools` rejected anything it could not find there. But a tool declaring
`network="egress_allowlist"` -- every tool in the default catalog -- executes inside the
operator-provisioned worker image, whose only path onto the host is a read-only `/evidence` bind
mount. The question and the answer were about different machines:

* image built correctly, scanners not installed on the orchestrator -> every catalogued tool
  reported `requires_operator_configuration`, a false negative about the framework's own
  capability, with no way for the operator to tell it from a real misconfiguration;
* the reverse -> selection succeeds, then execution dies inside the container with a docker
  error, attributed to execution rather than to a missing binary.

Neither is a safety hole: a tool that cannot start cannot leave scope, and every other gate is
untouched. Both misinform, which is the thing this project treats as a defect in its own right.

The fix is evidence, not another attestation. `ContainerImageEnvironment` asks the image -- it
runs `which <binary>` *in a container on that image*, with `network="none"`, and caches the
answer per binary. That is the same kind of honesty the registry already practises when it
refuses to report a version it has not observed: an operator who wants to know whether a tool
can run gets an answer obtained from the machine that would run it.

Three outcomes, never two. `present` and `absent` are answers; `indeterminate` is what you get
when the probe itself could not run (no container runtime, image absent under `--pull never`, no
`which` in the image), and it is reported as such rather than being folded into "absent" -- the
difference between "your image lacks httpx" and "I could not look" is the whole value of asking.
"""
from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass, field

#: Orchestrator platform names, matching `ToolDefinition.supported_os`.
_PLATFORM = {"win32": "windows", "linux": "linux", "darwin": "darwin"}

PRESENT, ABSENT, INDETERMINATE = "present", "absent", "indeterminate"

#: A binary name the framework is willing to probe. The value comes from a `ToolDefinition`, not
#: from a caller, but a probe builds an argv, so it is bounded here too rather than trusted.
_SAFE_BINARY = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-+"


def safe_binary_name(name) -> bool:
    text = str(name or "")
    return bool(text) and len(text) <= 64 and not text.startswith("-") \
        and all(ch in _SAFE_BINARY for ch in text)


def touches_network(definition) -> bool:
    """Whether this tool gets network access, from EITHER field that can grant it.

    `ToolDefinition.network` is the catalog's declaration; `ToolSpec.network` is what
    `WorkerManager` actually hands the backend (`backend.run(..., network=spec.network)`). They
    are different objects and can disagree, so every decision that depends on "does this tool
    touch the network" takes the stricter of the two -- a disagreement can then only ever
    over-constrain. Reading one of them alone is what once let a mismatched registration skip
    the egress attestation and the container requirement and land on the subprocess backend,
    which accepts a network argument and ignores it.

    It decides where the tool runs, too, and therefore where its binary has to exist: a tool
    that touches the network is containerized, so its binary lives in the image.
    """
    declared = getattr(definition, "network", "none")
    spec = getattr(getattr(definition, "spec", None), "network", "none")
    return declared != "none" or spec != "none"


@dataclass(frozen=True)
class Presence:
    """What an environment found when it looked for a binary."""
    state: str                      # present | absent | indeterminate
    path: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.state == PRESENT


class HostEnvironment:
    """The orchestrator process's own machine. The right answer only for a local tool."""

    kind = "host"

    def __init__(self, *, platform: str | None = None, which=None, access=None):
        self.platform = platform or _PLATFORM.get(sys.platform, sys.platform)
        self._which = which or shutil.which
        self._access = access or os.access

    @property
    def label(self) -> str:
        return "host:" + self.platform

    def locate(self, binary: str) -> Presence:
        if not safe_binary_name(binary):
            return Presence(INDETERMINATE, detail="unsafe binary name; not probed")
        located = self._which(binary)
        if located is None:
            return Presence(ABSENT, detail="not on the orchestrator's PATH")
        if not self._access(located, os.X_OK):
            return Presence(ABSENT, path=located, detail="found but not executable")
        return Presence(PRESENT, path=located)


class ContainerImageEnvironment:
    """The worker image, asked by running ``which`` inside a container on it.

    `network="none"`, so the probe needs no egress attestation and can reach nothing: it is a
    question about the image's filesystem, not about the network. The answer is cached for this
    object's lifetime and deliberately not persisted -- an operator who rebuilds the image
    between runs must not be told yesterday's answer.
    """

    kind = "image"

    #: The worker image is a Linux image whatever the orchestrator runs, so a tool's
    #: `supported_os` is checked against the container's platform rather than the host's. An
    #: operator running Windows containers can say so.
    def __init__(self, backend, *, workdir, platform: str = "linux", timeout_seconds: int = 20,
                 audit=None, limits=None):
        self.backend = backend
        self.workdir = workdir
        self.platform = platform
        self.timeout_seconds = int(timeout_seconds)
        self.audit = audit or (lambda event, details: None)
        self._limits = limits
        self._cache: dict[str, Presence] = {}

    @property
    def image(self) -> str:
        return str(getattr(self.backend, "image", "unknown"))

    @property
    def label(self) -> str:
        return "image:" + self.image

    def _resource_limits(self):
        if self._limits is not None:
            return self._limits
        from core.workers.resources import ResourceLimits
        return ResourceLimits(wall_clock_seconds=self.timeout_seconds, max_output_bytes=8192)

    def locate(self, binary: str) -> Presence:
        if not safe_binary_name(binary):
            return Presence(INDETERMINATE, detail="unsafe binary name; not probed")
        if binary in self._cache:
            return self._cache[binary]
        presence = self._probe(binary)
        self._cache[binary] = presence
        self.audit("tools.image_probe", {"image": self.image, "binary": binary,
                                         "state": presence.state, "detail": presence.detail})
        return presence

    def _probe(self, binary: str) -> Presence:
        workdir = self.workdir
        try:
            os.makedirs(workdir, exist_ok=True)
        except OSError as exc:
            return Presence(INDETERMINATE, detail="probe workdir unavailable: " + str(exc)[:120])
        try:
            result = self.backend.run(["which", binary], cwd=str(workdir),
                                      limits=self._resource_limits(), network="none")
        except Exception as exc:                 # runtime missing, config refused, OS error
            return Presence(INDETERMINATE,
                            detail=type(exc).__name__ + ": " + str(exc)[:160])
        output = (result.output or b"")
        text = output.decode("utf-8", "replace").strip() if isinstance(output, bytes) else str(output).strip()
        if getattr(result, "timed_out", False):
            return Presence(INDETERMINATE, detail="the probe timed out")
        status = result.exit_status
        if status == 0 and text:
            return Presence(PRESENT, path=text.splitlines()[0].strip())
        if status == 0:
            # `which` says yes and prints nothing: an answer we cannot act on.
            return Presence(INDETERMINATE, detail="which exited 0 without a path")
        if status == 1:
            return Presence(ABSENT, detail="not on the image's PATH")
        # 125 (docker could not run), 126/127 (`which` itself missing): we did not get to ask.
        return Presence(INDETERMINATE,
                        detail="probe exit " + str(status) + ": " + text[:160])


@dataclass
class ExecutionEnvironments:
    """Which machine to ask about which tool.

    A tool that touches the network is containerized, so its binary must be in the image; a
    local tool runs in the orchestrator's own process tree, so its binary must be on the host.
    One object answers both, and `ToolRegistry.select_tools` consults it per tool rather than
    assuming one machine for all of them.

    With no image environment -- no container backend configured -- a containerized tool's
    availability is `indeterminate`, not `absent`: such a tool cannot run here anyway (the
    isolation gate refuses it), and saying "I could not look" is the true statement.
    """
    host: HostEnvironment = field(default_factory=HostEnvironment)
    image: ContainerImageEnvironment | None = None

    def for_tool(self, definition):
        if touches_network(definition):
            return self.image if self.image is not None else _UNPROBEABLE
        return self.host


class _NoImageEnvironment:
    """Stands in for an image that cannot be asked, and says exactly that."""

    kind = "image"
    platform = "linux"
    label = "image:not-configured"

    def locate(self, binary: str) -> Presence:
        return Presence(INDETERMINATE,
                        detail="this tool runs in a container and no container backend is "
                               "configured, so the image could not be probed")


_UNPROBEABLE = _NoImageEnvironment()

HOST = HostEnvironment()

__all__ = ["ABSENT", "ContainerImageEnvironment", "ExecutionEnvironments", "HOST",
           "HostEnvironment", "INDETERMINATE", "PRESENT", "Presence", "safe_binary_name",
           "touches_network"]
