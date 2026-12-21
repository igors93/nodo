#pragma once

#include <filesystem>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__linux__)
#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <atomic>
#include <fcntl.h>
#include <sys/event.h>
#include <unistd.h>
#endif

namespace nodo::node::detail {

// Observe replacement/removal of immutable segment names, including on
// filesystems with coarse timestamps. Never rearm a watch. A single
// event, an overflow, an unavailable watch or a poll error requires replay.
// This is only an invalidation hint, never a source of authenticated roots.
class ArchiveDirectoryGuard final {
public:
  explicit ArchiveDirectoryGuard(const std::filesystem::path &path) noexcept {
#ifdef _WIN32
    m_event = ::FindFirstChangeNotificationW(
        path.c_str(), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                                 FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE |
                                 FILE_NOTIFY_CHANGE_LAST_WRITE);
#elif defined(__linux__)
    m_events = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (m_events >= 0 && ::inotify_add_watch(m_events, path.c_str(),
            IN_ATTRIB | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MODIFY |
            IN_MOVE_SELF | IN_MOVED_FROM | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW) < 0) {
      ::close(m_events);
      m_events = -1;
    }
#elif defined(__APPLE__)
    m_directory = ::open(path.c_str(), O_EVTONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (m_directory < 0) return;
    m_events = ::kqueue();
    if (m_events < 0) return;
    struct kevent change {};
    EV_SET(&change, m_directory, EVFILT_VNODE, EV_ADD | EV_ONESHOT,
           NOTE_DELETE | NOTE_WRITE | NOTE_RENAME | NOTE_REVOKE | NOTE_ATTRIB, 0, nullptr);
    if (::fcntl(m_events, F_SETFD, FD_CLOEXEC) < 0 ||
        ::kevent(m_events, &change, 1, nullptr, 0, nullptr) < 0) {
      ::close(m_events);
      m_events = -1;
    }
#else
    (void)path;
#endif
  }

  ~ArchiveDirectoryGuard() {
#ifdef _WIN32
    if (m_event != INVALID_HANDLE_VALUE) ::FindCloseChangeNotification(m_event);
#elif defined(__linux__) || defined(__APPLE__)
    if (m_events >= 0) ::close(m_events);
#ifdef __APPLE__
    if (m_directory >= 0) ::close(m_directory);
#endif
#endif
  }
  ArchiveDirectoryGuard(const ArchiveDirectoryGuard &) = delete;
  ArchiveDirectoryGuard &operator=(const ArchiveDirectoryGuard &) = delete;

  bool unchanged() const noexcept {
#ifdef _WIN32
    return m_event != INVALID_HANDLE_VALUE && ::WaitForSingleObject(m_event, 0) == WAIT_TIMEOUT;
#elif defined(__linux__)
    pollfd events{m_events, POLLIN, 0};
    return m_events >= 0 && ::poll(&events, 1, 0) == 0;
#elif defined(__APPLE__)
    if (m_events < 0 || m_changed.load()) return false;
    struct kevent event {};
    const timespec noWait{};
    // Reading a one-shot kqueue event consumes it. Retain the invalidation
    // for every later use of this same verified prefix.
    if (::kevent(m_events, nullptr, 0, &event, 1, &noWait) != 0) m_changed.store(true);
    return !m_changed.load();
#else
    return false;
#endif
  }

private:
#ifdef _WIN32
  HANDLE m_event = INVALID_HANDLE_VALUE;
#elif defined(__linux__) || defined(__APPLE__)
  int m_events = -1;
#ifdef __APPLE__
  int m_directory = -1;
  mutable std::atomic<bool> m_changed{false};
#endif
#endif
};

} // namespace nodo::node::detail
