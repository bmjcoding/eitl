"""The web service's configuration is read strictly: the people table maps
principals, never emails, and nothing ambiguous loads."""

import copy

import pytest
from fake_idp import ISSUER, SECRET
from web_support import PEOPLE, SERVICE

from eitl.web.config import ConfigError, load, parse


def test_the_files_load_with_the_secret_read_from_its_file(tmp_path):
    import tomllib  # noqa: F401  (the files are TOML)
    (tmp_path / "secret").write_text(SECRET + "\n")
    (tmp_path / "people.toml").write_text(
        f'[[principal]]\nissuer = "{ISSUER}"\nsubject = "sub-ana"\nperson = "ana"\n')
    (tmp_path / "web.toml").write_text(f'''
public_origin = "https://eitl.test"
people = "people.toml"
[providers.corp]
issuer = "{ISSUER}"
client_id = "eitl"
client_secret_file = "secret"
groups_claim = "roles"
[providers.corp.groups]
refunds-experts = "4f1c-group-id"
[providers.corp.levels.approve]
acr = ["phr"]
''')
    config = load(tmp_path / "web.toml")
    assert config.person(ISSUER, "sub-ana") == "ana" and config.person(ISSUER, "ana@example.com") is None
    assert config.providers["corp"].client_secret == SECRET
    assert SECRET not in repr(config)
    corp = config.providers["corp"]
    assert corp.group_names(["4f1c-group-id", "refunds-leads", 3]) == {"refunds-experts"}  # only mapped ones
    assert corp.levels_met("phr", None) == ["approve"] and corp.levels_met("pwd", ["pwd"]) == []
    changed = parse(dict(SERVICE, providers={"corp": SERVICE["providers"]["corp"] | {
        "levels": {"approve": {"acr": ["pwd"]}}}}), PEOPLE, secrets={"corp": SECRET})
    regrouped = parse(dict(SERVICE, providers={"corp": SERVICE["providers"]["corp"] | {
        "groups": {"refunds-experts": "another-id"}}}), PEOPLE, secrets={"corp": SECRET})
    translations = {c.providers["corp"].translation for c in (
        changed, regrouped, parse(SERVICE, PEOPLE, secrets={"corp": SECRET}))}
    assert len(translations) == 3  # a changed translation is a different identity


def _broken(change):
    service, people = copy.deepcopy(SERVICE), copy.deepcopy(PEOPLE)
    change(service, people)
    return service, people


BROKEN = {
    "an unknown key": lambda s, p: s["providers"]["corp"].update(userinfo=True),
    "an http issuer": lambda s, p: [x.update(issuer="http://idp.test") for x in (s["providers"]["corp"],
                                                                                 *p["principal"])],
    "an origin with a path": lambda s, p: s.update(public_origin="https://eitl.test/app"),
    "profile policy in the service file": lambda s, p: s.update(profiles={"refunds": {"sign_level": None}}),
    "a group mapped to nothing": lambda s, p: s["providers"]["corp"].update(groups={"refunds-experts": ""}),
    "an audience that isn't a name": lambda s, p: s["providers"]["corp"].update(audiences=[7]),
    "a development switch that isn't true or false": lambda s, p: s.update(development="yes"),
    "an empty level": lambda s, p: s["providers"]["corp"]["levels"].update(weak={}),
    "a principal listed twice": lambda s, p: p["principal"].append(dict(p["principal"][0], person="ben")),
    "a principal of an unknown issuer": lambda s, p: p["principal"].append(
        {"issuer": "https://elsewhere.test", "subject": "x", "person": "ana"}),
    "a principal by email": lambda s, p: p["principal"].append(
        {"issuer": ISSUER, "email": "ana@example.com", "person": "ana"}),
}


@pytest.mark.parametrize("why", BROKEN)
def test_an_ambiguous_configuration_refuses_to_load(why):
    service, people = _broken(BROKEN[why])
    with pytest.raises(ConfigError):
        parse(service, people, secrets={"corp": SECRET})
