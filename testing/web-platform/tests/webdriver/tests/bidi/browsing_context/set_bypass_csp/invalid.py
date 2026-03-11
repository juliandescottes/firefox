import pytest

import webdriver.bidi.error as error


pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("value", [False, 42, {}, [], "true"])
async def test_params_bypass_invalid_type(bidi_session, new_tab, value):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=[new_tab["context"]],
            bypass=value
        )


@pytest.mark.parametrize("value", [False, 42, {}, []])
async def test_params_contexts_invalid_type(bidi_session, value):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=value,
            bypass=True
        )


async def test_params_contexts_invalid_value(bidi_session):
    with pytest.raises(error.NoSuchFrameException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=["_invalid_"],
            bypass=True
        )


async def test_params_contexts_iframe(bidi_session, new_tab, get_test_page):
    url = get_test_page(as_frame=True)
    await bidi_session.browsing_context.navigate(
        context=new_tab["context"],
        url=url,
        wait="complete")

    contexts = await bidi_session.browsing_context.get_tree(root=new_tab["context"])
    assert len(contexts) == 1
    frames = contexts[0]["children"]
    assert len(frames) == 1
    frame_context = frames[0]["context"]

    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=[frame_context],
            bypass=True
        )


async def test_params_contexts_empty_list(bidi_session):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=[],
            bypass=True
        )


@pytest.mark.parametrize("value", [None, False, 42, {}, []])
async def test_params_contexts_entry_invalid_type(bidi_session, value):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=[value],
            bypass=True
        )


@pytest.mark.parametrize("value", [True, "foo", 42, {}])
async def test_params_user_contexts_invalid_type(bidi_session, value):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            user_contexts=value,
            bypass=True
        )


async def test_params_user_contexts_empty_list(bidi_session):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            user_contexts=[],
            bypass=True
        )


@pytest.mark.parametrize("value", [None, False, 42, {}, []])
async def test_params_user_contexts_entry_invalid_type(bidi_session, value):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            user_contexts=[value],
            bypass=True
        )


@pytest.mark.parametrize("value", ["", "somestring"])
async def test_params_user_contexts_entry_invalid_value(bidi_session, value):
    with pytest.raises(error.NoSuchUserContextException):
        await bidi_session.browsing_context.set_bypass_CSP(
            user_contexts=[value],
            bypass=True
        )


async def test_params_both_user_contexts_and_contexts(bidi_session, top_context):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(
            contexts=[top_context["context"]],
            user_contexts=["default"],
            bypass=True
        )


async def test_params_no_user_contexts_and_contexts(bidi_session):
    with pytest.raises(error.InvalidArgumentException):
        await bidi_session.browsing_context.set_bypass_CSP(bypass=True)
