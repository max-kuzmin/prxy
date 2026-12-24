using System.Net.Sockets;
using System.Text;

namespace Prxy.Logging;

public sealed class FileLogger : IDisposable
{
    private const long MaxFileSizeBytes = 10 * 1024 * 1024;

    private readonly string _filePath;
    private readonly string _backupPath;
    private readonly int _processId;
    private readonly bool _enabled;
    private readonly Lock _lock = new();
    private StreamWriter? _writer;
    private bool _disposed;

    public static FileLogger Disabled { get; } = new();

    private FileLogger()
    {
        _filePath = string.Empty;
        _backupPath = string.Empty;
        _processId = 0;
        _enabled = false;
    }

    public FileLogger(string filePath)
    {
        _filePath = Path.GetFullPath(filePath);
        _backupPath = $"{_filePath}.1";
        _processId = Environment.ProcessId;
        _enabled = true;
        OpenWriter();
    }

    public bool IsEnabled => _enabled;

    public string FilePath => _filePath;

    public void Info(string message) => WriteEntry("INFO", message, null);

    public void Warning(string message) => WriteEntry("WARN", message, null);

    public void Warning(string message, Exception exception) => WriteEntry("WARN", message, exception);

    public void Error(string message, Exception exception) => WriteEntry("ERROR", message, exception);

    public void Fatal(string message, Exception exception) => WriteEntry("FATAL", message, exception);

    public void Dispose()
    {
        if (!_enabled)
            return;

        lock (_lock)
        {
            if (_disposed)
                return;

            _disposed = true;
            try
            {
                _writer?.Flush();
                _writer?.Dispose();
            }
            catch
            {
            }
            _writer = null;
        }
    }

    private void OpenWriter()
    {
        try
        {
            var directory = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            RotateIfNeeded();
            var stream = new FileStream(_filePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
            _writer = new StreamWriter(stream, new UTF8Encoding(false))
            {
                AutoFlush = true
            };
        }
        catch
        {
            _writer = null;
        }
    }

    private void RotateIfNeeded()
    {
        try
        {
            var fileInfo = new FileInfo(_filePath);
            if (!fileInfo.Exists || fileInfo.Length < MaxFileSizeBytes)
                return;

            _writer?.Dispose();
            _writer = null;

            if (File.Exists(_backupPath))
                File.Delete(_backupPath);

            File.Move(_filePath, _backupPath);
        }
        catch
        {
        }
    }

    private void WriteEntry(string level, string message, Exception? exception)
    {
        if (!_enabled)
            return;

        var sb = new StringBuilder(256);
        sb.Append('[');
        sb.Append(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff"));
        sb.Append("] [");
        sb.Append(level);
        sb.Append("] [PID:");
        sb.Append(_processId);
        sb.Append("] [T:");
        sb.Append(Environment.CurrentManagedThreadId);
        sb.Append("] ");
        sb.AppendLine(message);

        if (exception != null)
            AppendException(sb, exception, 0);

        var entry = sb.ToString();

        lock (_lock)
        {
            try
            {
                if (_writer != null && !_disposed)
                {
                    if (NeedsRotation())
                        OpenWriter();

                    if (_writer != null)
                    {
                        _writer.Write(entry);
                        _writer.Flush();
                        return;
                    }
                }

                File.AppendAllText(_filePath, entry, new UTF8Encoding(false));
            }
            catch
            {
            }
        }
    }

    private bool NeedsRotation()
    {
        try
        {
            return _writer != null && _writer.BaseStream.Length >= MaxFileSizeBytes;
        }
        catch
        {
            return false;
        }
    }

    private static void AppendException(StringBuilder sb, Exception exception, int depth)
    {
        var indent = new string(' ', depth * 2);
        sb.Append(indent);
        sb.Append("Exception: ");
        sb.Append(exception.GetType().FullName);
        sb.Append(" (HResult=0x");
        sb.Append(exception.HResult.ToString("X8"));
        if (exception is SocketException socketException)
        {
            sb.Append(", SocketError=");
            sb.Append(socketException.SocketErrorCode);
        }
        sb.Append("): ");
        sb.AppendLine(exception.Message);

        if (!string.IsNullOrWhiteSpace(exception.StackTrace))
        {
            var lines = exception.StackTrace.Split('\n');
            for (var i = 0; i < lines.Length; i++)
            {
                var line = lines[i].TrimEnd('\r');
                if (line.Length == 0)
                    continue;

                sb.Append(indent);
                sb.Append("  ");
                sb.AppendLine(line);
            }
        }

        if (exception is AggregateException aggregateException)
        {
            for (var i = 0; i < aggregateException.InnerExceptions.Count; i++)
            {
                sb.Append(indent);
                sb.Append("  Inner[");
                sb.Append(i);
                sb.AppendLine("]:");
                AppendException(sb, aggregateException.InnerExceptions[i], depth + 2);
            }
        }
        else if (exception.InnerException != null)
        {
            sb.Append(indent);
            sb.AppendLine("  Inner:");
            AppendException(sb, exception.InnerException, depth + 1);
        }
    }
}
