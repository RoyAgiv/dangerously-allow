import Foundation
import XCTest
@testable import DangerouslyAllowCore

final class AuthenticationAttemptsTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("authentication-attempts-\(UUID().uuidString)")
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    func testOnlyTwoCompletedSubmissionsAcrossRestarts() {
        let first = AuthenticationAttempts(directory: directory)
        XCTAssertEqual(AuthenticationAttempts.defaultLimit, 2)
        XCTAssertTrue(first.canSubmit())
        XCTAssertTrue(first.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
        let restarted = AuthenticationAttempts(directory: directory)
        XCTAssertTrue(restarted.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
        let next = AuthenticationAttempts(directory: directory)
        XCTAssertFalse(next.canSubmit())
        XCTAssertFalse(next.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
    }

    func testIncompleteEntryOrMissingTargetDoesNotConsumeBudget() {
        let attempts = AuthenticationAttempts(directory: directory)
        for _ in 0..<10 {
            XCTAssertFalse(attempts.reserveCompletedSubmission(entryVerified: false, targetAvailable: true))
            XCTAssertFalse(attempts.reserveCompletedSubmission(entryVerified: true, targetAvailable: false))
        }
        XCTAssertTrue(attempts.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
        XCTAssertTrue(attempts.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
        XCTAssertFalse(attempts.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
    }

    func testOwnerNotificationIsDurableAndOneTime() {
        let attempts = AuthenticationAttempts(directory: directory)
        XCTAssertEqual(attempts.claimOwnerNotice(), true)
        XCTAssertEqual(AuthenticationAttempts(directory: directory).claimOwnerNotice(), false)
    }

    func testUnavailableOrInsecureStorageFailsClosed() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        let attempts = AuthenticationAttempts(directory: directory)
        XCTAssertFalse(attempts.canSubmit())
        XCTAssertFalse(attempts.reserveCompletedSubmission(entryVerified: true, targetAvailable: true))
    }

    func testConcurrentWatchersCannotClaimAThirdSubmission() {
        let lock = NSLock()
        var granted = 0
        DispatchQueue.concurrentPerform(iterations: 12) { _ in
            if AuthenticationAttempts(directory: self.directory)
                .reserveCompletedSubmission(entryVerified: true, targetAvailable: true) {
                lock.lock()
                granted += 1
                lock.unlock()
            }
        }
        XCTAssertLessThanOrEqual(granted, 2)
        XCTAssertEqual(granted, 2)
        XCTAssertFalse(AuthenticationAttempts(directory: directory).canSubmit())
    }
}
