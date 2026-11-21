from types import SimpleNamespace

from backend.workers.voice_teaching_jobs import select_teaching_clips


def _segment(start, end, speaker):
    return SimpleNamespace(start=start, end=end, speaker=speaker)


def _named(index, start, name):
    return SimpleNamespace(
        corrected_speaker=name, segment_index=index, segment_start_time=start
    )


def test_keeps_only_long_clean_clips_and_the_longest_five():
    segments = [
        _segment(0.0, 2.0, "Skye"),  # too short
        _segment(10.0, 14.0, "Skye"),  # talked over by Anna
        _segment(12.0, 16.0, "Anna"),
        *[_segment(100.0 + 20 * i, 103.0 + 20 * i + i, "Skye") for i in range(7)],
    ]
    annotations = [
        _named(i, segment.start, "Skye")
        for i, segment in enumerate(segments)
        if segment.speaker == "Skye"
    ]

    chosen = select_teaching_clips(segments, annotations)

    assert list(chosen) == ["Skye"]
    lengths = [segment.end - segment.start for _, segment in chosen["Skye"]]
    assert lengths == [9.0, 8.0, 7.0, 6.0, 5.0]


def test_skips_placeholder_names_and_labels_that_did_not_survive():
    segments = [_segment(0.0, 5.0, "Unknown Speaker 1"), _segment(6.0, 11.0, "Anna")]
    annotations = [
        _named(0, 0.0, "Unknown Speaker 1"),
        _named(1, 6.0, "Skye"),  # the active transcript says Anna now
    ]

    assert select_teaching_clips(segments, annotations) == {}
