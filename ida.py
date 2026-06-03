import ida_auto
import ida_ida
import ida_kernwin
import time

class AnalysisTimer:
    def __init__(self):
        self.start_time = time.time()
        self.min_ea = ida_ida.inf_get_min_ea()
        self.max_ea = ida_ida.inf_get_max_ea()
        self.total_range = self.max_ea - self.min_ea
        self.timer_obj = None
        # Initialize the display structure for IDA 9.x compatibility
        self.display_info = ida_auto.auto_display_t()

    def format_time(self, seconds):
        if seconds < 60:
            return f"{seconds:.1f}s"
        return f"{int(seconds // 60)}m {int(seconds % 60)}s"

    def run(self):
        if ida_auto.auto_is_ok():
            print("[Monitor] Analysis is already finished.")
            return

        print(f"[Monitor] Starting ETA calculation for {hex(self.total_range)} bytes...")
        self.timer_obj = ida_kernwin.register_timer(2000, self.update_callback)

    def update_callback(self):
        # 1. Check if analysis finished
        if ida_auto.auto_is_ok():
            print("\n[Monitor] Auto-analysis complete!")
            return -1 

        # 2. Fix: Pass the display_info object to get_auto_display
        # This populates self.display_info.ea with the current address
        ida_auto.get_auto_display(self.display_info)
        current_ea = self.display_info.ea
        
        # 3. Calculate progress
        if current_ea < self.min_ea or current_ea > self.max_ea:
            # Sometimes IDA returns 0xffffffff if it's between stages
            print("Analysis: Switching stages...")
            return 2000

        processed = current_ea - self.min_ea
        progress_pct = (processed / self.total_range) * 100
        elapsed = time.time() - self.start_time
        
        if progress_pct > 0.5:
            total_estimated_seconds = elapsed / (progress_pct / 100)
            remaining_seconds = total_estimated_seconds - elapsed
            
            print(f"Progress: {progress_pct:.2f}% | "
                  f"Elapsed: {self.format_time(elapsed)} | "
                  f"ETA: {self.format_time(remaining_seconds)} | "
                  f"At: {hex(current_ea)}")
        else:
            print(f"Progress: Calculating... | At: {hex(current_ea)}")

        return 2000 

print("--- Analysis Monitor Fixed & Loaded ---")
monitor = AnalysisTimer()
monitor.run()