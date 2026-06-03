"""
Voice-to-RE — Push-to-Talk button for hands-free analysis.
Uses speech_recognition library (pip install SpeechRecognition pyaudio).
Falls back to a text input if audio is unavailable.
"""
import threading

try:
    from PyQt5 import QtWidgets, QtCore, QtGui
except ImportError:
    try:
        from PySide6 import QtWidgets, QtCore, QtGui
    except ImportError:
        from PySide2 import QtWidgets, QtCore, QtGui


class VoiceButton(QtWidgets.QPushButton):
    """Push-to-talk button that transcribes speech and sends it to the agent."""

    transcription_ready = QtCore.pyqtSignal(str)

    STYLE_IDLE = (
        "QPushButton { background: #16213e; color: #d4d4d4; border: 1px solid #0f3460; "
        "padding: 4px 10px; border-radius: 3px; font-size: 9pt; } "
        "QPushButton:hover { background: #0f3460; border-color: #e94560; }"
    )
    STYLE_RECORDING = (
        "QPushButton { background: #B22222; color: white; border: 2px solid #FF4444; "
        "padding: 4px 10px; border-radius: 3px; font-size: 9pt; font-weight: bold; } "
    )

    def __init__(self, on_transcription, parent=None):
        super().__init__("🎤 Voice", parent)
        self.setStyleSheet(self.STYLE_IDLE)
        self.setCheckable(True)
        self._recording = False
        self._sr = None
        self._mic = None
        self._on_transcription = on_transcription
        self.transcription_ready.connect(self._handle_transcription)
        self.clicked.connect(self._toggle_recording)
        self._check_availability()

    def _check_availability(self):
        try:
            import speech_recognition as sr
            self._sr = sr
            # Test microphone availability
            sr.Microphone()
            self.setToolTip("Click to start recording (uses Google Speech Recognition)")
        except ImportError:
            self.setToolTip("Install: pip install SpeechRecognition pyaudio")
            self.setEnabled(False)
            self.setText("🎤 (no audio)")
        except Exception:
            self.setToolTip("No microphone detected")
            self.setEnabled(False)
            self.setText("🎤 (no mic)")

    def _toggle_recording(self):
        if not self._sr:
            return

        if self.isChecked():
            self._start_recording()
        else:
            # Recording stops automatically after speech ends
            pass

    def _start_recording(self):
        self.setText("🔴 Listening...")
        self.setStyleSheet(self.STYLE_RECORDING)

        def _record():
            try:
                recognizer = self._sr.Recognizer()
                with self._sr.Microphone() as source:
                    recognizer.adjust_for_ambient_noise(source, duration=0.5)
                    audio = recognizer.listen(source, timeout=10, phrase_time_limit=30)

                # Transcribe using Google (free, no API key needed)
                try:
                    text = recognizer.recognize_google(audio)
                    self.transcription_ready.emit(text)
                except self._sr.UnknownValueError:
                    self.transcription_ready.emit("")
                except self._sr.RequestError as e:
                    self.transcription_ready.emit(f"[Speech API error: {e}]")
            except Exception as e:
                self.transcription_ready.emit(f"[Recording error: {e}]")

        threading.Thread(target=_record, daemon=True).start()

    def _handle_transcription(self, text):
        self.setText("🎤 Voice")
        self.setStyleSheet(self.STYLE_IDLE)
        self.setChecked(False)

        if text and not text.startswith("["):
            self._on_transcription(text)
