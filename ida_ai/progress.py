"""Progress and ETA estimation helpers for long-running analysis modes."""

import json
import os
import pickle
import time

from .utils import ensure_dir, load_json, save_json


class ETAEstimator:
    """Linear ETA estimator with optional historical samples."""

    def __init__(self, workspace_path=None):
        self.workspace_path = workspace_path
        self.started_at = time.time()
        self.completed = 0
        self.total = 0
        self.samples = []
        self.history_path = None
        self.model_path = os.path.join(os.path.expanduser("~"), ".ida_ai", "models", "eta_predictor.pkl")
        self.model = None
        self.model_info = {}
        if workspace_path:
            ensure_dir(os.path.join(workspace_path, "metrics"))
            self.history_path = os.path.join(workspace_path, "metrics", "eta_history.json")
            self.samples = load_json(self.history_path, [])
            if not isinstance(self.samples, list):
                self.samples = []
        self._load_model()

    def start(self, total):
        self.started_at = time.time()
        self.total = int(total or 0)
        self.completed = 0

    def update(self, completed=None, total=None, remaining_items=None):
        if completed is not None:
            self.completed = int(completed)
        if total is not None:
            self.total = int(total)
        return self.estimate(remaining_items=remaining_items)

    def estimate(self, remaining_items=None):
        elapsed = max(time.time() - self.started_at, 0.001)
        rate = self.completed / elapsed if self.completed > 0 else 0.0
        remaining = max(self.total - self.completed, 0)
        eta_seconds = (remaining / rate) if rate > 0 else None
        method = "linear"
        confidence = 0.35

        if remaining_items:
            predicted = sum(max(self.predict_duration(item), 0.1) for item in remaining_items)
            if predicted > 0:
                eta_seconds = predicted
                method = "model" if self.model else "history"
                confidence = 0.8 if self.model else 0.6
        elif self.samples and rate <= 0:
            avg = self._historical_average()
            if avg:
                eta_seconds = avg * remaining
                method = "history"
                confidence = 0.5

        if self.completed >= 10:
            confidence = max(confidence, 0.75)
        elif self.completed >= 3:
            confidence = max(confidence, 0.55)
        return {
            "completed": self.completed,
            "total": self.total,
            "elapsed_seconds": round(elapsed, 1),
            "rate_per_minute": round(rate * 60, 2),
            "eta_seconds": round(eta_seconds, 1) if eta_seconds is not None else None,
            "eta_human": self.format_seconds(eta_seconds),
            "confidence": confidence,
            "method": method,
        }

    def record_item(self, item_id, duration_seconds, metadata=None):
        sample = {
            "item_id": item_id,
            "duration_seconds": duration_seconds,
            "metadata": metadata or {},
            "timestamp": time.time(),
        }
        self.samples.append(sample)
        if len(self.samples) > 5000:
            self.samples = self.samples[-5000:]
        if self.history_path:
            save_json(self.history_path, self.samples)
        if len(self.samples) >= 20 and len(self.samples) % 25 == 0:
            self.train_model()
        return sample

    def _load_model(self):
        try:
            with open(self.model_path, "rb") as f:
                payload = pickle.load(f)
            self.model = payload.get("model")
            self.model_info = payload.get("info", {})
        except Exception:
            self.model = None
            self.model_info = {}

    def _save_model(self):
        ensure_dir(os.path.dirname(self.model_path))
        with open(self.model_path, "wb") as f:
            pickle.dump({"model": self.model, "info": self.model_info}, f)

    def _features(self, metadata):
        metadata = metadata or {}
        return [
            float(metadata.get("size", 0) or 0),
            float(metadata.get("xrefs_to_count", metadata.get("xrefs_to", 0)) or 0),
            float(metadata.get("xrefs_from_count", metadata.get("xrefs_from", 0)) or 0),
            float(metadata.get("strings_count", metadata.get("strings", 0)) or 0),
            float(metadata.get("priority_score", metadata.get("_priority_score", 0.0)) or 0.0),
        ]

    def train_model(self, min_samples=20):
        usable = [s for s in self.samples if s.get("duration_seconds") is not None]
        if len(usable) < min_samples:
            return {"status": "not_enough_samples", "samples": len(usable), "min_samples": min_samples}
        try:
            from sklearn.linear_model import HuberRegressor
            x = [self._features(s.get("metadata", {})) for s in usable]
            y = [float(s.get("duration_seconds", 0.0)) for s in usable]
            model = HuberRegressor()
            model.fit(x, y)
            self.model = model
            self.model_info = {
                "trained_at": time.time(),
                "samples": len(usable),
                "features": ["size", "xrefs_to_count", "xrefs_from_count", "strings_count", "priority_score"],
            }
            self._save_model()
            return {"status": "ok", "samples": len(usable), "model_path": self.model_path}
        except Exception as e:
            return {"status": "fallback", "samples": len(usable), "error": str(e)}

    def predict_duration(self, metadata):
        if self.model:
            try:
                return float(self.model.predict([self._features(metadata)])[0])
            except Exception:
                pass
        return self._historical_average(metadata)

    def _historical_average(self, metadata=None):
        usable = [float(s.get("duration_seconds", 0.0)) for s in self.samples if float(s.get("duration_seconds", 0.0) or 0.0) > 0]
        if not usable:
            return None
        return sum(usable) / len(usable)

    def stats(self):
        avg = self._historical_average()
        return {
            "samples": len(self.samples),
            "average_duration_seconds": round(avg, 2) if avg else None,
            "model_loaded": self.model is not None,
            "model_path": self.model_path,
            "model_info": self.model_info,
        }

    @staticmethod
    def format_seconds(seconds):
        if seconds is None:
            return "estimating"
        seconds = int(max(seconds, 0))
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        secs = seconds % 60
        if hours:
            return f"{hours}h {minutes}m"
        if minutes:
            return f"{minutes}m {secs}s"
        return f"{secs}s"
