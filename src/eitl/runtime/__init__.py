"""Portable EITL composition. Only public facts and external key paths enter."""

from contextlib import closing

from eitl.assistant import Assistant
from eitl.evidence import EvidenceGate, Reviewer
from eitl.identity import Identity, UnknownIdentity
from eitl.proxy_model import ResponsesProvider
from eitl.register import Register
from eitl.release import GitShipping
from eitl.remote import RemotePlugin, RemoteRepo
from eitl.runtime.coordinator import RemoteCoordinator, coordinator_bindings
from eitl.remote_contract import bindings
from eitl.service_client import Operation, ServiceClient, bounded_file
from eitl.web.app import App
from eitl.web.auth import WebIdentities

from .config import Deployment, engineers, load


class PlatformReader:
    """Automation has only the platform role, no browser session or signing grant."""

    def __init__(self, reader, profile, browser=None, *, directory=None, people=()):
        self.reader, self.profile, self.browser = reader, profile, browser
        self.directory, self.people = directory, frozenset(people)

    def resolve(self, principal, profile):
        if principal == self.reader and profile == self.profile:
            return Identity(self.reader, frozenset({"platform"}))
        if self.browser is not None:
            try:
                return self.browser.resolve(principal, profile)
            except UnknownIdentity:
                pass
        if (
            profile == self.profile
            and self.directory is not None
            and principal in engineers(self.directory, profile, self.people)
        ):
            return Identity(principal, frozenset({"engineer"}))
        raise UnknownIdentity("unconfigured platform identity")

    def person_of(self, issuer, subject):
        return self.browser.person_of(issuer, subject) if self.browser is not None else None


class Composition:
    def __init__(self, config: Deployment):
        self.config = config
        self.client = ServiceClient(
            **config.proxy,
            operations=bindings(config.contract)
            | {"model.responses": Operation("POST", "/openai/v1/responses")}
            | coordinator_bindings(),
        )
        self.repo = RemoteRepo(self.client, config.source["repository"], actor=config.reader)
        self.provider = ResponsesProvider(
            self.client, models={config.model["assistant"], config.model["reviewer"]}
        )
        self.assistant = Assistant(self.provider, config.model["assistant"])
        prompt = bounded_file(config.model["reviewer_prompt_file"], 65536).decode("utf-8")
        if not prompt.strip():
            raise ValueError("configured reviewer prompt required")
        self.reviewer = Reviewer(
            self.provider,
            model=config.model["reviewer"],
            prompt=prompt,
            version=config.model["reviewer_version"],
        )

    def preflight(self):
        """Finite startup reads, before the web database owner exists. No dispatch."""
        from eitl.runtime.coordinator import RemoteCoordinator

        with closing(self.plugin()) as plugin:
            described = plugin.describe()
        if described["profile"]["name"] != self.config.contract.profile:
            raise ValueError("configured plugin profile mismatch")
        if self.repo.ref("refs/heads/main") is None:
            raise ValueError("configured source is not initialized")
        RemoteCoordinator(self.client, actor=self.config.reader).active(self.config.contract.profile)

    def plugin(self):
        return RemotePlugin(self.client, self.config.contract, actor=self.config.reader)

    def register(self, identities, signing, seals):
        """The register factory Interface; a new connection is created on its caller's owner."""
        if seals is not self.config.web.seals:
            raise ValueError("configured private approval keys required")
        reg = Register(
            self.config.register,
            identities=PlatformReader(
                self.config.reader,
                self.config.contract.profile,
                identities or WebIdentities(self.config.web),
                directory=self.config.engineering_directory,
                people=self.config.web.people.values(),
            ),
            gates=EvidenceGate(),
            signing=signing,
            seals=seals,
            shipping=GitShipping(self.repo, self.plugin, reader=self.config.reader),
            plugins={self.config.contract.profile: self.plugin},
        )
        try:
            # Refuse an empty/new or unrelated register; initialization is operator work.
            if reg.latest_profile_document(self.config.contract.profile) is None:
                raise ValueError("configured profile is not initialized")
        except BaseException:
            reg.close()
            raise
        return reg

    def web(self):
        return App(self.config.web, self.register, assistant=self.assistant)

    def activities(self, client):
        from eitl.durable.activities import Activities
        from eitl.remote import RemoteGitRef

        identities = PlatformReader(
            self.config.reader,
            self.config.contract.profile,
            WebIdentities(self.config.web),
            directory=self.config.engineering_directory,
            people=self.config.web.people.values(),
        )
        with closing(self.register(identities, None, self.config.web.seals)):
            pass
        return Activities(
            self.config.register,
            self.plugin,
            reviewer=self.reviewer,
            reader=self.config.reader,
            identities=identities,
            gates=EvidenceGate(),
            repo=self.repo,
            ref_factory=RemoteGitRef,
            coordinator=RemoteCoordinator(self.client, actor=self.config.reader),
            client=client,
            signing=None,
            seals=self.config.web.seals,
        )


__all__ = ["Composition", "Deployment", "load"]
