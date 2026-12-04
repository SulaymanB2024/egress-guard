import Foundation

private var timebase: mach_timebase_info_data_t = {
    var info = mach_timebase_info_data_t()
    mach_timebase_info(&info)
    return info
}()

private func ticks(_ ns: UInt64) -> UInt64 { ns * UInt64(timebase.denom) / UInt64(timebase.numer) }

/// Ask for the scheduling audio threads get: a short, bounded slice whenever the thread wakes, so ticks land within
/// a fraction of a millisecond.
func makeThreadRealtime() {
    var policy = thread_time_constraint_policy_data_t(period: 0, computation: UInt32(ticks(300_000)),
                                                      constraint: UInt32(ticks(1_000_000)), preemptible: 1)
    let count = mach_msg_type_number_t(MemoryLayout<thread_time_constraint_policy_data_t>.size / MemoryLayout<integer_t>.size)
    _ = withUnsafeMutablePointer(to: &policy) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            thread_policy_set(pthread_mach_thread_np(pthread_self()), thread_policy_flavor_t(THREAD_TIME_CONSTRAINT_POLICY), $0, count)
        }
    }
}

/// Sleep until `due` (DispatchTime uptime nanoseconds), or until `wake` is signalled while more than a millisecond
/// remains. The last millisecond is a precise mach_wait_until.
func sleep(until due: UInt64, wake: DispatchSemaphore) {
    let now = DispatchTime.now().uptimeNanoseconds
    if due > now + 1_500_000 {
        _ = wake.wait(timeout: DispatchTime(uptimeNanoseconds: due - 1_000_000))
    } else if due > now {
        mach_wait_until(mach_absolute_time() + ticks(due - now))
    }
}

/// How late 60 Hz ticks land on this Mac with the poster's wait, for `egress-input-shaper timing`.
func measureTiming(seconds: Double) -> [String: Double] {
    var late: [Double] = []
    let done = DispatchSemaphore(value: 0)
    let thread = Thread {
        makeThreadRealtime()
        let wake = DispatchSemaphore(value: 0)
        let start = DispatchTime.now().uptimeNanoseconds + 20_000_000
        let count = Int(seconds * 60)
        for k in 0..<count {
            let due = start + UInt64(k) * 16_666_667
            while DispatchTime.now().uptimeNanoseconds < due { sleep(until: due, wake: wake) }
            late.append(Double(DispatchTime.now().uptimeNanoseconds - due) / 1000)
        }
        done.signal()
    }
    thread.qualityOfService = .userInteractive
    thread.start()
    done.wait()
    let sorted = late.sorted()
    let at = { (q: Double) in sorted[min(sorted.count - 1, Int(q * Double(sorted.count)))] }
    return ["ticks": Double(sorted.count), "late_p50_us": at(0.5), "late_p99_us": at(0.99), "late_max_us": sorted.last ?? 0]
}
