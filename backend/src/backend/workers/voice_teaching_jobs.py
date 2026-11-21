"""Publish and learn the speaker names a user just applied to one conversation.

First the job tells plugins the transcript has a new version (``transcript.revised``),
so a slow memory job never delays them. Then it teaches the voices.

The diarization apply route enqueues this job, so enrollment never runs inside
the web request and waits its turn on a busy local machine. Unlike the
``speaker_finetuning`` cron (every applied annotation, no gate) it keeps only
clean clips: human labels, at least ``ENROLL_MIN_DURATION`` long, no cross-talk,
the longest ``ENROLL_DEFAULT_PER_SPEAKER`` per name. Every annotation it weighed
is marked trained, so the cron never enrolls the scraps this job turned down.
"""

import logging
from datetime import datetime, timezone

from backend.constants import is_non_enrollable_speaker
from backend.controllers.queue_controller import JOB_RESULT_TTL, default_queue
from backend.models.annotation import Annotation, AnnotationSource, AnnotationType
from backend.models.conversation import Conversation
from backend.models.job import async_job
from backend.services import privacy
from backend.services.speaker_enrollment import capture_evidence
from backend.speaker_recognition_client import SpeakerRecognitionClient
from backend.utils.audio_chunk_utils import reconstruct_audio_segment

logger = logging.getLogger(__name__)

TEACH_TIMEOUT_SECONDS = 900


def select_teaching_clips(segments, annotations) -> dict[str, list]:
    """The clean clips to enroll, per speaker name: ``{name: [(annotation, segment)]}``.

    A clip qualifies when its annotation still names that segment in the active
    transcript, the name is a real person, the segment is long enough and no
    other person talks over it. The longest clips win.
    """
    # Lazy import: the routers package imports annotation_routes, which imports
    # this module — a top-level import here would be circular.
    from backend.routers.modules.finetuning_routes import (
        ENROLL_DEFAULT_PER_SPEAKER,
        ENROLL_MIN_DURATION,
        _overlaps_other_person,
        _resolve_relabeled_segment,
    )

    by_name: dict[str, list] = {}
    used: set[int] = set()
    for annotation in annotations:
        name = annotation.corrected_speaker
        if is_non_enrollable_speaker(name):
            continue
        index = _resolve_relabeled_segment(segments, annotation)
        if index is None or index in used:
            continue
        segment = segments[index]
        if segment.end - segment.start < ENROLL_MIN_DURATION:
            continue
        if _overlaps_other_person(segments, index):
            continue
        used.add(index)
        by_name.setdefault(name, []).append((annotation, segment))
    return {
        name: sorted(clips, key=lambda clip: clip[1].end - clip[1].start, reverse=True)[
            :ENROLL_DEFAULT_PER_SPEAKER
        ]
        for name, clips in by_name.items()
    }


async def _mark_trained(annotation, error: str | None = None) -> None:
    if error:
        annotation.training_attempts = (annotation.training_attempts or 0) + 1
        annotation.training_error = error
    else:
        annotation.processed_by = (
            f"{annotation.processed_by},training"
            if annotation.processed_by
            else "training"
        )
        annotation.training_error = None
    annotation.updated_at = datetime.now(timezone.utc)
    await annotation.save()


async def _teach_clip(client, conversation, visibility, name: str, segment) -> str:
    """Add one clip to ``name``'s voice (making the speaker when new)."""
    conversation_id = conversation.conversation_id
    evidence = await capture_evidence(visibility, [conversation_id])
    wav = await reconstruct_audio_segment(
        conversation_id=conversation_id,
        start_time=segment.start,
        end_time=segment.end,
    )
    if not wav:
        raise ValueError("No audio for segment")
    await visibility.assert_current()
    existing = await client.get_speaker_by_name(
        speaker_name=name, user_id=conversation.user_id
    )
    shared = {
        "audio_data": wav,
        "user_id": conversation.user_id,
        "speaker_name": name,
        "conversation_ids": [conversation_id],
        "visibility": visibility,
        "evidence_records": evidence,
    }
    if existing:
        result = await client.append_to_speaker(speaker_id=existing["id"], **shared)
    else:
        result = await client.enroll_new_speaker(**shared)
    await visibility.assert_current()
    if "error" in result:
        raise ValueError(str(result.get("error"))[:80])
    if result.get("status") == "already_enrolled":
        return "skipped"
    return "appended" if existing else "enrolled"


async def _announce_revision(conversation) -> None:
    """Tell plugins the transcript changed now: no processing job may delay that."""
    if conversation.memory_space_id:
        return  # an isolated space publishes on merge, not here
    # Lazy import: plugin_service imports workers.
    from backend.plugins.events import PluginEvent
    from backend.services.plugin_service import dispatch_plugin_event

    try:
        await dispatch_plugin_event(
            event=PluginEvent.TRANSCRIPT_REVISED,
            user_id=str(conversation.user_id),
            data={"conversation_id": conversation.conversation_id},
            description=f"conversation={conversation.conversation_id[:12]}",
        )
    except privacy.PrivacyHeld:
        logger.info(
            "Transcript revision of %s held by privacy",
            conversation.conversation_id[:8],
        )
    except Exception:  # noqa: BLE001 - a plugin must not stop voice teaching
        logger.exception("Transcript revision event failed")


@async_job(redis=False, beanie=True, timeout=TEACH_TIMEOUT_SECONDS)
async def teach_voices_job(conversation_id: str) -> dict:
    counts = {"enrolled": 0, "appended": 0, "skipped": 0, "failed": 0}
    result = {"conversation_id": conversation_id, "speakers": [], **counts}
    conversation = await Conversation.find_one(
        Conversation.conversation_id == conversation_id
    )
    if not conversation or not conversation.active_transcript:
        return {**result, "message": "Conversation has no transcript"}
    await _announce_revision(conversation)
    pending = [
        annotation
        for annotation in await Annotation.find(
            Annotation.annotation_type == AnnotationType.DIARIZATION,
            Annotation.conversation_id == conversation_id,
            Annotation.user_id == conversation.user_id,
            Annotation.processed == True,  # noqa: E712 - Beanie query expression
            Annotation.source == AnnotationSource.USER,
        ).to_list()
        if "training" not in (annotation.processed_by or "")
    ]
    if not pending:
        return {**result, "message": "No new speaker names"}
    client = SpeakerRecognitionClient()
    if not client.enabled:
        return {**result, "message": "Speaker recognition service not enabled"}

    try:
        policy = await privacy.require_record(conversation)
        visibility = privacy.ConversationPrivacyFilter()
        visibility.snapshots[str(conversation.user_id)] = policy
        chosen = select_teaching_clips(conversation.active_transcript.segments, pending)
        failed_ids = set()
        for name, clips in chosen.items():
            for annotation, segment in clips:
                try:
                    counts[
                        await _teach_clip(
                            client, conversation, visibility, name, segment
                        )
                    ] += 1
                except privacy.PrivacyHeld:
                    raise
                except Exception as error:
                    counts["failed"] += 1
                    failed_ids.add(annotation.id)
                    logger.warning(
                        "🎤 Voice teaching for %s: a clip of %.1fs failed: %s",
                        conversation_id[:8],
                        segment.end - segment.start,
                        error,
                    )
                    await _mark_trained(annotation, f"Teach failed: {error}")
        async with visibility.publication():
            for annotation in pending:
                if annotation.id not in failed_ids:
                    await _mark_trained(annotation)
    except privacy.PrivacyHeld:
        return {**result, **counts, "message": "Held by privacy"}

    logger.info(
        "🎤 Voice teaching for %s: %d new, %d appended, %d failed",
        conversation_id[:8],
        counts["enrolled"],
        counts["appended"],
        counts["failed"],
    )
    return {**result, **counts, "speakers": sorted(chosen)}


def enqueue_voice_teaching(conversation_id: str):
    """Queue one teaching job per conversation; a second request replaces the first."""
    return default_queue.enqueue(
        teach_voices_job,
        conversation_id,
        job_id=f"teach_voices_{conversation_id[:12]}",
        job_timeout=TEACH_TIMEOUT_SECONDS,
        result_ttl=JOB_RESULT_TTL,
        description=f"Teach voices from conversation {conversation_id[:8]}",
        meta={"conversation_id": conversation_id},
    )
