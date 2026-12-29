import numpy as np

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


def evaluate_predictions(y_true, y_pred):
    """
    Evaluate anomaly detection predictions.

    Label convention:
        0 = Normal
        1 = Attack / Anomaly
    """

    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)

    if len(y_true) == 0:
        raise ValueError("Evaluation data cannot be empty")

    if len(y_true) != len(y_pred):
        raise ValueError("Actual and predicted labels must have equal length")

    if not np.isin(y_true, [0, 1]).all():
        raise ValueError("Actual labels must contain only 0 and 1")

    if not np.isin(y_pred, [0, 1]).all():
        raise ValueError("Predicted labels must contain only 0 and 1")

    tn, fp, fn, tp = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn) if (fp + tn) > 0 else 0.0
    )

    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(
            precision_score(y_true, y_pred, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true, y_pred, zero_division=0)
        ),
        "f1_score": float(
            f1_score(y_true, y_pred, zero_division=0)
        ),
        "false_positive_rate": float(false_positive_rate),
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp)
        }
    }