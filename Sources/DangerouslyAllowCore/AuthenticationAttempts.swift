import Foundation
import Darwin

/// Durable, host-local budget for unresolved automatic password submissions.
/// One broker credential may be used by multiple system apps, so the budget
/// is shared rather than keyed by a mutable dialog label, PID or fingerprint.
/// A disappeared sheet, time window or process restart is not proof that the
/// credential worked. Only the owner may explicitly re-arm after review.
public struct AuthenticationAttempts {
    public static let defaultLimit = 2
    public let directory: URL

    public init(directory: URL = OwnerConsentAudit.defaultDirectory()
        .appendingPathComponent("authentication-submissions", isDirectory: true)) {
        self.directory = directory
    }

    private func readyDirectory() -> Bool {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            let a = try fm.attributesOfItem(atPath: directory.path)
            return a[.type] as? FileAttributeType == .typeDirectory
                && (a[.ownerAccountID] as? NSNumber)?.uint32Value == geteuid()
                && ((a[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o777) & 0o077 == 0
        } catch {
            return false
        }
    }

    private func slot(_ index: Int) -> URL {
        directory.appendingPathComponent("submission-\(index)")
    }

    /// nil means the state cannot be read safely, not an unused slot.
    private func exists(_ url: URL) -> Bool? {
        var info = stat()
        if lstat(url.path, &info) == 0 { return true }
        return errno == ENOENT ? false : nil
    }

    public func canSubmit() -> Bool {
        guard readyDirectory() else { return false }
        var free = false
        for n in 1...Self.defaultLimit {
            guard let present = exists(slot(n)) else { return false }
            free = free || !present
        }
        return free
    }

    /// A slot is claimed atomically across concurrent watcher processes before
    /// dispatch. A crash or ambiguous AXPress outcome must not grant another
    /// attempt. Incomplete entry and a missing target never claim a slot.
    public func reserveCompletedSubmission(entryVerified: Bool, targetAvailable: Bool) -> Bool {
        guard entryVerified, targetAvailable, readyDirectory() else { return false }
        for n in 1...Self.defaultLimit {
            switch createMarker(slot(n)) {
            case .created: return true
            case .existing: continue
            case .unavailable: return false
            }
        }
        return false
    }

    /// Returns true once per unresolved budget, false if already notified,
    /// nil if persistence is unavailable. No credential or prompt is stored.
    public func claimOwnerNotice() -> Bool? {
        guard readyDirectory() else { return nil }
        switch createMarker(directory.appendingPathComponent("owner-notified")) {
        case .created: return true
        case .existing: return false
        case .unavailable: return nil
        }
    }

    private enum MarkerResult { case created, existing, unavailable }

    private func createMarker(_ url: URL) -> MarkerResult {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return errno == EEXIST ? .existing : .unavailable }
        let synced = fsync(fd) == 0
        _ = close(fd)
        // A failed persistence check leaves the marker occupied (fail closed).
        guard synced else { return .unavailable }
        let dir = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { return .unavailable }
        let dirSynced = fsync(dir) == 0
        _ = close(dir)
        return dirSynced ? .created : .unavailable
    }
}
