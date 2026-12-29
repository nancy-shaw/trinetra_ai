import pytest

from trinetra_detection.ml.evaluation import (
    evaluate_predictions
)


def test_evaluation_metrics():

    actual = [0, 0, 1, 1]
    predicted = [0, 1, 1, 0]

    result = evaluate_predictions(actual, predicted)

    assert result["accuracy"] == 0.5
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["f1_score"] == 0.5
    assert result["false_positive_rate"] == 0.5


def test_confusion_matrix():

    actual = [0, 0, 1, 1]
    predicted = [0, 1, 1, 0]

    result = evaluate_predictions(actual, predicted)

    matrix = result["confusion_matrix"]

    assert matrix["true_negative"] == 1
    assert matrix["false_positive"] == 1
    assert matrix["false_negative"] == 1
    assert matrix["true_positive"] == 1


def test_perfect_predictions():

    actual = [0, 0, 1, 1]

    result = evaluate_predictions(actual, actual)

    assert result["accuracy"] == 1.0
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["f1_score"] == 1.0
    assert result["false_positive_rate"] == 0.0


def test_empty_data():

    with pytest.raises(ValueError):
        evaluate_predictions([], [])


def test_unequal_lengths():

    with pytest.raises(ValueError):
        evaluate_predictions([0, 1], [0])


def test_invalid_labels():

    with pytest.raises(ValueError):
        evaluate_predictions([0, 2], [0, 1])