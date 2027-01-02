"""Offline checks for the AppImageHub import."""

import asyncio
from unittest.mock import MagicMock

import aiohttp

from sync_linux_apps import fetch_appimages


def test_fetch_appimages_keeps_apps_with_null_metadata() -> None:
    response = MagicMock(spec=aiohttp.ClientResponse)
    response.json.return_value = {
        "items": [
            {"name": "No links", "links": None, "categories": None},
            {
                "name": "No icons",
                "icons": None,
                "authors": [{"url": "https://example.org"}],
                "links": [{"type": "Download", "url": "https://example.org/app"}],
            },
            {
                "name": "No authors",
                "authors": None,
                "icons": ["app.svg"],
                "categories": ["Office", None],
                "links": [
                    {"type": "Homepage", "url": "https://example.org"},
                    {"type": "Download", "url": "https://example.org/releases"},
                ],
            },
        ]
    }
    session = MagicMock(spec=aiohttp.ClientSession)
    session.get.return_value.__aenter__.return_value = response

    apps = asyncio.run(fetch_appimages(session))

    assert [app.name for app in apps] == ["No links", "No icons", "No authors"]
    no_links, no_icons, no_authors = apps
    assert no_links.download_url is None
    assert no_links.categories == []
    assert no_icons.icon_url is None
    assert no_icons.homepage == "https://example.org"
    assert no_icons.download_url == "https://example.org/app"
    assert no_authors.homepage is None
    assert no_authors.icon_url == "app.svg"
    assert no_authors.categories == ["Office"]
    assert no_authors.download_url == "https://example.org/releases"
