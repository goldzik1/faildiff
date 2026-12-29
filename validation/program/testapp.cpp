// testapp.exe measures a folder of notes with several threads, lets a helper process pack
// the text and writes a report.
//
// It is made to be recorded with Process Monitor. Names, order, timing and the number of
// operations differ from one good run to the next, as they do in larger programs. Failures
// come from outside, see world.ps1. The program knows nothing about them.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <format>
#include <functional>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

enum ExitCode { exitSuccess = 0, exitUnexpected = 1, exitSettings = 10, exitRegistry = 20, exitPacking = 30 };

class Failure : public std::runtime_error {
public:
    Failure(const std::string& message, ExitCode code) : std::runtime_error(message), exitCode(code) {}
    const ExitCode exitCode;
};

std::string toUtf8(const fs::path& text) {
    const std::u8string utf8 = text.u8string();
    return {utf8.begin(), utf8.end()};
}

[[noreturn]] void fail(const char* action, const fs::path& object, ExitCode code = exitUnexpected,
                       DWORD error = GetLastError()) {
    throw Failure(std::format("{} {}: error {}", action, toUtf8(object), error), code);
}

// Cleans up when a scope ends, also after a failure.
template <typename Action>
struct AtExit {
    const Action action;
    ~AtExit() { action(); }
};
template <typename Action>
AtExit(Action) -> AtExit<Action>;

int randomBetween(int lowest, int highest) {
    thread_local std::mt19937 engine{std::random_device{}()};
    return std::uniform_int_distribution<int>(lowest, highest)(engine);
}

// Larger programs wait for disks and networks. Without such pauses the first thread could
// empty the queue before the last one has started.
void pause(int shortest, int longest) {
    Sleep(static_cast<DWORD>(randomBetween(shortest, longest)));
}

std::wstring newGuid() {
    UUID id;
    RPC_WSTR text = nullptr;
    if (UuidCreate(&id) != RPC_S_OK || UuidToStringW(&id, &text) != RPC_S_OK) fail("cannot create", L"a GUID");
    const AtExit freeText{[&] { RpcStringFreeW(&text); }};
    return std::format(L"{{{}}}", reinterpret_cast<const wchar_t*>(text));
}

fs::path programPath() {
    wchar_t path[1024];
    if (!GetModuleFileNameW(nullptr, path, 1024)) fail("cannot find", L"the program");
    return path;
}

fs::path dataFolder() {
    wchar_t path[1024] = L"";
    GetEnvironmentVariableW(L"LOCALAPPDATA", path, 1024);
    return fs::path(path) / L"FaildiffTestApp";
}

struct HandleCloser {
    using pointer = HANDLE;
    void operator()(HANDLE handle) const { CloseHandle(handle); }
};
using Handle = std::unique_ptr<HANDLE, HandleCloser>;

Handle tryOpen(const fs::path& file, DWORD access, DWORD disposition,
               DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE) {
    const HANDLE handle = CreateFileW(file.c_str(), access, share, nullptr, disposition, 0, nullptr);
    return Handle(handle == INVALID_HANDLE_VALUE ? nullptr : handle);
}

Handle openFile(const fs::path& file, DWORD access, DWORD disposition, ExitCode code = exitUnexpected) {
    Handle handle = tryOpen(file, access, disposition);
    if (!handle) fail("cannot open", file, code);
    return handle;
}

// Returns an empty text at the end of the file or of the pipe.
std::string readBlock(HANDLE file, int size) {
    std::string block(size, '\0');
    DWORD count = 0;
    const BOOL done = ReadFile(file, block.data(), size, &count, nullptr);
    if (!done && GetLastError() != ERROR_BROKEN_PIPE) fail("cannot read from", L"a file");
    block.resize(count);
    return block;
}

std::string readAll(HANDLE file) {
    std::string content;
    for (std::string block; !(block = readBlock(file, 2048)).empty();) content += block;
    return content;
}

void writeText(HANDLE file, std::string_view text) {
    DWORD count = 0;
    const BOOL done = WriteFile(file, text.data(), static_cast<DWORD>(text.size()), &count, nullptr);
    if (!done) fail("cannot write to", L"a file");
}

void logLine(const std::string& message) {
    // The helper writes to the same file. Appending keeps the lines of both processes whole.
    static const Handle file = tryOpen(dataFolder() / L"testapp.log", FILE_APPEND_DATA, OPEN_ALWAYS);
    SYSTEMTIME now;
    GetLocalTime(&now);
    const std::string line = std::format("{:02}:{:02}:{:02}.{:03} {}/{} {}\r\n", now.wHour, now.wMinute, now.wSecond,
                                         now.wMilliseconds, GetCurrentProcessId(), GetCurrentThreadId(), message);
    DWORD count = 0;
    WriteFile(file.get(), line.data(), static_cast<DWORD>(line.size()), &count, nullptr);
}

// Another thread, another instance or a virus scanner may hold a file for a moment.
template <typename Action>
bool retryWhileInUse(Action action) {
    for (int attempt = 1; !action(); ++attempt) {
        const DWORD error = GetLastError();
        const bool inUse = error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED ||
                           error == ERROR_DIR_NOT_EMPTY;
        if (!inUse || attempt == 1'000) return false;
        logLine(std::format("in use, trying again: error {}", error));
        pause(1, 15);
    }
    return true;
}

void moveFile(const fs::path& from, const fs::path& to) {
    constexpr DWORD flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED;
    const bool done = retryWhileInUse([&] { return MoveFileExW(from.c_str(), to.c_str(), flags); });
    if (!done) fail("cannot replace", to);
}

void removeAll(const fs::path& path) {
    retryWhileInUse([&] {
        std::error_code error;
        fs::remove_all(path, error);
        SetLastError(error.value());
        return !error;
    });
}

const std::wstring registryRoot = L"Software\\FaildiffTestApp";

// The next version looks for the settings of its report in a new place, as after an update that forgot to
// take them over. Only the second round of the validation needs it, see build.ps1 -Next.
#ifdef NEXT_VERSION
#define REPORT_KEY L"\\2.0\\Report"
#else
#define REPORT_KEY L"\\Report"
#endif

// A value without a fallback has to be there.
std::wstring readRegistry(const std::wstring& subkey, const wchar_t* name, const wchar_t* fallback = nullptr) {
    const std::wstring key = registryRoot + subkey;
    wchar_t text[256];
    DWORD size = sizeof text;
    const LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, key.c_str(), name, RRF_RT_REG_SZ, nullptr, text, &size);
    if (status == ERROR_SUCCESS) return text;
    if (!fallback) fail("cannot read", L"HKCU\\" + key + L"\\" + name, exitRegistry, status);
    return fallback;
}

// Only onlookers need what is written here, so nothing depends on success.
void writeRegistry(const std::wstring& subkey, const wchar_t* name, const std::wstring& text) {
    const std::wstring key = registryRoot + subkey;
    const DWORD size = static_cast<DWORD>((text.size() + 1) * sizeof(wchar_t));
    RegSetKeyValueW(HKEY_CURRENT_USER, key.c_str(), name, REG_SZ, text.c_str(), size);
}

struct Settings {
    int workers;
    int blockSize;
    fs::path input;
    fs::path results;
};

// The first line of an ini file names a section, so every value follows a line break.
int numberFrom(const std::string& ini, const std::string& name, int lowest, int highest) {
    const size_t found = ini.find("\n" + name + "=");
    if (found == std::string::npos) return lowest;
    return std::clamp(std::atoi(&ini[found + name.size() + 2]), lowest, highest);
}

Settings readSettings() {
    // A file beside the program wins, so that the program can be carried around on a stick.
    Handle file = tryOpen(programPath().parent_path() / L"settings.ini", GENERIC_READ, OPEN_EXISTING);
    if (!file) file = openFile(dataFolder() / L"settings.ini", GENERIC_READ, OPEN_EXISTING, exitSettings);
    const std::string ini = readAll(file.get());
    return {numberFrom(ini, "workers", 6, 32), numberFrom(ini, "block_size", 256, 65'536),
            dataFolder() / readRegistry(L"", L"InputFolder", L"input"),
            dataFolder() / readRegistry(L"", L"ResultFolder", L"results")};
}

using PackText = size_t (*)(const char* text, size_t length, char* packed);

// The work of the helper process. Returns the size of the packed text.
std::string packFile(const std::wstring& id, const fs::path& source, const fs::path& target) {
    writeRegistry(L"\\Sessions\\" + id, L"HelperProcessId", std::to_wstring(GetCurrentProcessId()));
    const std::wstring codecName = readRegistry(L"\\Packing", L"Codec", L"testcodec.dll");
    const HMODULE codec = LoadLibraryW(codecName.c_str());
    if (!codec) fail("cannot load", codecName, exitPacking);
    const AtExit unload{[&] { FreeLibrary(codec); }};
    const auto packText = reinterpret_cast<PackText>(GetProcAddress(codec, "PackText"));
    if (!packText) fail("cannot find PackText in", codecName, exitPacking);

    const std::string text = readAll(openFile(source, GENERIC_READ, OPEN_EXISTING).get());
    std::string packed(text.size(), '\0');
    packed.resize(packText(text.data(), text.size(), packed.data()));
    if (packed.empty() != text.empty()) throw Failure("the text cannot be packed", exitPacking);
    writeText(openFile(target, GENERIC_WRITE, CREATE_ALWAYS).get(), packed);
    return std::to_string(packed.size());
}

// Starts this program once more and returns what it prints.
std::string askHelper(const std::wstring& arguments) {
    HANDLE readEnd = nullptr;
    HANDLE writeEnd = nullptr;
    if (!CreatePipe(&readEnd, &writeEnd, nullptr, 0)) fail("cannot create", L"a pipe");
    const Handle ours(readEnd);
    Handle theirs(writeEnd);
    SetHandleInformation(theirs.get(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

    const fs::path program = programPath();
    std::wstring commandLine = std::format(L"\"{}\" {}", program.native(), arguments);
    STARTUPINFOW startup{.cb = sizeof startup, .dwFlags = STARTF_USESTDHANDLES};
    startup.hStdOutput = startup.hStdError = theirs.get();
    PROCESS_INFORMATION started{};
    // The helper speaks only through the pipe, and without a console no window can flash up.
    const BOOL done = CreateProcessW(program.c_str(), commandLine.data(), nullptr, nullptr, TRUE,
                                     DETACHED_PROCESS, nullptr, nullptr, &startup, &started);
    if (!done) fail("cannot start", program, exitPacking);
    const Handle process(started.hProcess);
    const Handle thread(started.hThread);
    theirs.reset();

    // The answer is short enough for the pipe, so the helper never waits for its reader.
    if (WaitForSingleObject(process.get(), 30'000) != WAIT_OBJECT_0) {
        TerminateProcess(process.get(), exitUnexpected);
        throw Failure("the helper does not come to an end", exitPacking);
    }
    std::string answer = readAll(ours.get());
    answer.erase(answer.find_last_not_of("\r\n") + 1);
    DWORD exitCode = exitUnexpected;
    GetExitCodeProcess(process.get(), &exitCode);
    // Ended from outside, a helper may leave exit code 0, but then there is no answer.
    if (exitCode != exitSuccess || answer.empty()) {
        throw Failure(std::format("the helper failed with exit code {}: {}", exitCode, answer), exitPacking);
    }
    return answer;
}

// Returns when all threads have ended. After a failure the others finish their current job.
void runJobs(const std::vector<std::function<void()>>& jobs, int threadCount) {
    std::atomic<size_t> next = 0;
    std::once_flag failed;
    std::exception_ptr failure;
    const auto work = [&] {
        for (size_t i; (i = next++) < jobs.size();) {
            try {
                jobs[i]();
            } catch (const std::exception& error) {
                next = jobs.size();
                logLine(std::format("a job failed, no more jobs are started: {}", error.what()));
                std::call_once(failed, [&] { failure = std::current_exception(); });
            }
        }
    };
    std::vector<std::jthread> threads;
    for (int i = 0; i < threadCount; ++i) threads.emplace_back(work);
    threads.clear();
    if (failure) std::rethrow_exception(failure);
}

struct Note {
    fs::path source;
    fs::path plain;
    std::string name;
    std::string category;
    std::string tags;
    std::string excerpts;
    int words = 0;
    int lines = 0;
};

// The codec knows nothing but lower-case letters and blanks.
std::string makePlain(std::string text) {
    for (char& character : text) {
        if (character >= 'A' && character <= 'Z') character |= 0x20;
        if (character < 'a' || character > 'z') character = ' ';
    }
    return text;
}

class Batch {
public:
    explicit Batch(const Settings& settings) : settings_(settings) {}

    std::string run() {
        writeRegistry(sessionKey_, L"ProcessId", std::to_wstring(GetCurrentProcessId()));
        const AtExit removeKey{[&] { RegDeleteTreeW(HKEY_CURRENT_USER, (registryRoot + sessionKey_).c_str()); }};
        fs::create_directory(tempFolder_);
        const AtExit removeFolder{[&] { removeAll(tempFolder_); }};
        const std::jthread watch([this](const std::stop_token& stop) { watchDisk(stop); });

        fs::create_directory(settings_.results);
        DeleteFileW(journal_.c_str());
        findNotes();
        measureNotes();
        const std::string packedSize = packNotes();
        saveReport(packedSize);
        return std::format("{} notes packed into {} bytes", notes_.size(), packedSize);
    }

private:
    void watchDisk(const std::stop_token& stop) const {
        while (!stop.stop_requested()) {
            ULARGE_INTEGER available{};
            GetDiskFreeSpaceExW(dataFolder().c_str(), &available, nullptr, nullptr);
            writeRegistry(sessionKey_, L"FreeMegabytes", std::to_wstring(available.QuadPart >> 20));
            writeRegistry(sessionKey_, L"NotesDone", std::to_wstring(notesDone_));
            pause(20, 90);
        }
    }

    void findNotes() {
        for (const fs::directory_entry& entry : fs::directory_iterator(settings_.input)) {
            if (entry.path().extension() != L".txt") continue;
            notes_.push_back({.source = entry.path(), .name = toUtf8(entry.path().stem())});
        }
    }

    void measureNotes() {
        std::vector<std::function<void()>> jobs;
        for (Note& note : notes_) jobs.push_back([this, &note] { measure(note); });
        // The format of the report depends on no note, so its turn may come anywhere in between.
        const int quarter = static_cast<int>(jobs.size() / 4);
        const int turn = randomBetween(quarter, 3 * quarter);
        jobs.insert(jobs.begin() + turn, [this] { prepareReport(); });
        runJobs(jobs, settings_.workers);
    }

    void prepareReport() {
        title_ = toUtf8(readRegistry(REPORT_KEY, L"Title", L"Notes"));
        rowFormat_ = toUtf8(readRegistry(REPORT_KEY, L"RowFormat"));
    }

    void measure(Note& note) {
        writeJournal("begin " + note.name);
        const std::wstring name = note.source.stem();
        writeRegistry(sessionKey_ + std::format(L"\\Thread-{}", GetCurrentThreadId()), L"Note", name);
        note.category = toUtf8(readRegistry(L"\\Notes\\" + name, L"Category", L"general"));
        const fs::path tagFile = fs::path(note.source).replace_extension(L".tags");
        const Handle tags = tryOpen(tagFile, GENERIC_READ, OPEN_EXISTING);
        note.tags = tags ? readAll(tags.get()) : "none";
        const Handle source = openFile(note.source, GENERIC_READ, OPEN_EXISTING);
        copyPlainText(source.get(), note);
        readExcerpts(source.get(), note);
        writeJournal("end " + note.name);
        ++notesDone_;
    }

    void copyPlainText(HANDLE source, Note& note) const {
        note.plain = newTempFile();
        const Handle plain = openFile(note.plain, GENERIC_WRITE, CREATE_ALWAYS);
        char previous = ' ';
        for (std::string text; !(text = readBlock(source, settings_.blockSize)).empty();) {
            note.lines += static_cast<int>(std::count(text.begin(), text.end(), '\n'));
            text = makePlain(std::move(text));
            for (const char character : text) {
                if (character != ' ' && previous == ' ') ++note.words;
                previous = character;
            }
            writeText(plain.get(), text);
            if (randomBetween(1, 2) == 1) pause(10, 70);
        }
    }

    // How many excerpts, and from where, is left to chance.
    void readExcerpts(HANDLE source, Note& note) const {
        const int size = static_cast<int>(fs::file_size(note.source));
        for (int count = randomBetween(1, 4); count > 0; --count) {
            const LARGE_INTEGER position{.QuadPart = randomBetween(0, size)};
            SetFilePointerEx(source, position, nullptr, FILE_BEGIN);
            note.excerpts += makePlain(readBlock(source, 32)) + "... ";
        }
    }

    void writeJournal(const std::string& entry) const {
        // Another instance may write to the journal as well, so the file itself is the lock.
        Handle journal;
        const bool opened = retryWhileInUse([&] {
            journal = tryOpen(journal_, FILE_APPEND_DATA, OPEN_ALWAYS, 0);
            return journal != nullptr;
        });
        if (!opened) fail("cannot open", journal_);
        writeText(journal.get(), entry + "\r\n");
    }

    fs::path newTempFile() const {
        wchar_t path[MAX_PATH];
        if (!GetTempFileNameW(tempFolder_.c_str(), L"fta", 0, path)) fail("cannot create a file in", tempFolder_);
        return path;
    }

    std::string packNotes() const {
        std::string text;
        for (const Note& note : notes_) text += readAll(openFile(note.plain, GENERIC_READ, OPEN_EXISTING).get());
        const fs::path merged = newTempFile();
        writeText(openFile(merged, GENERIC_WRITE, CREATE_ALWAYS).get(), text);
        const fs::path packed = newTempFile();
        const std::string packedSize =
            askHelper(std::format(L"--pack {} \"{}\" \"{}\"", id_, merged.native(), packed.native()));
        moveFile(packed, settings_.results / L"notes.pack");
        return packedSize;
    }

    void saveReport(const std::string& packedSize) const {
        std::string text = std::format("{}, packed into {} bytes\r\n", title_, packedSize);
        for (const Note& note : notes_) {
            text += std::vformat(rowFormat_, std::make_format_args(note.name, note.category, note.tags, note.words,
                                                                   note.lines, note.excerpts)) + "\r\n";
        }
        // Readers of the report must never see half of it.
        const fs::path draft = settings_.results / std::format(L"report-{}.tmp", id_);
        const AtExit removeDraft{[&] { removeAll(draft); }};
        writeText(openFile(draft, GENERIC_WRITE, CREATE_ALWAYS).get(), text);
        moveFile(draft, settings_.results / L"report.csv");
    }

    const Settings& settings_;
    const fs::path journal_ = dataFolder() / L"journal.txt";
    const std::wstring id_ = newGuid();
    const std::wstring sessionKey_ = L"\\Sessions\\" + id_;
    const fs::path tempFolder_ =
        fs::temp_directory_path() / std::format(L"FaildiffTestApp-{}-{}", GetCurrentProcessId(), id_);
    std::vector<Note> notes_;
    std::string title_;
    std::string rowFormat_;
    std::atomic<int> notesDone_ = 0;
};

std::string runApplication() {
    logLine("started");
    const Settings settings = readSettings();
    logLine(std::format("{} workers, blocks of {} bytes", settings.workers, settings.blockSize));
    const std::string summary = Batch(settings).run();
    logLine("finished: " + summary);
    return summary;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    // No error box may ever wait for a click.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    try {
        const bool isHelper = argc == 5 && std::wstring_view(argv[1]) == L"--pack";
        std::puts((isHelper ? packFile(argv[2], argv[3], argv[4]) : runApplication()).c_str());
        return exitSuccess;
    } catch (const std::exception& error) {
        const auto* failure = dynamic_cast<const Failure*>(&error);
        const int exitCode = failure ? failure->exitCode : exitUnexpected;
        logLine(std::format("stopped with exit code {}: {}", exitCode, error.what()));
        std::fprintf(stderr, "%s\n", error.what());
        return exitCode;
    }
}
