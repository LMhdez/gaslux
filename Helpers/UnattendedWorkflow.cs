using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Libertix.Installation;

namespace Libertix.Helpers
{
    public sealed class UnattendedOptions
    {
        private const int MaximumConfigBytes = 64 * 1024;

        public int SchemaVersion { get; set; }
        public string Distribution { get; set; }
        public int LinuxSizeGiB { get; set; }
        public string InstallationTarget { get; set; } = "windows";
        public string LinuxUsername { get; set; }
        public string LinuxPassword { get; set; }
        public string ComputerName { get; set; }
        public bool ShareWindowsFilesInLinux { get; set; }
        public bool ShareLinuxFilesInWindows { get; set; }
        public bool MigrateWindowsPreferences { get; set; }
        public string StatusPath { get; private set; }
        public string AcknowledgementPath { get; private set; }

        public void ClearPassword()
        {
            LinuxPassword = null;
        }

        internal static bool TryLoad(string path, out UnattendedOptions options, out string error)
        {
            options = null;
            error = null;
            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(path ?? string.Empty);
            }
            catch (Exception exception) when (
                exception is ArgumentException ||
                exception is NotSupportedException ||
                exception is PathTooLongException)
            {
                error = "The unattended configuration path is invalid.";
                return false;
            }

            string root = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Libertix",
                "Automation") + Path.DirectorySeparatorChar;
            if (!fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetExtension(fullPath), ".json", StringComparison.OrdinalIgnoreCase))
            {
                error = "The unattended configuration must be a JSON file inside the Libertix automation directory.";
                return false;
            }

            try
            {
                var info = new FileInfo(fullPath);
                if (!info.Exists || info.Length <= 0 || info.Length > MaximumConfigBytes)
                {
                    error = "The unattended configuration is missing, empty or too large.";
                    return false;
                }

                string json = File.ReadAllText(fullPath);
                options = JsonSerializer.Deserialize<UnattendedOptions>(
                    json,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (options == null || !options.Validate(out error))
                {
                    options = null;
                    return false;
                }

                string stem = Path.Combine(
                    Path.GetDirectoryName(fullPath),
                    Path.GetFileNameWithoutExtension(fullPath));
                options.StatusPath = stem + ".status.json";
                options.AcknowledgementPath = stem + ".ack";
                return true;
            }
            catch (Exception exception) when (
                exception is IOException ||
                exception is UnauthorizedAccessException ||
                exception is JsonException)
            {
                error = "The unattended configuration could not be read or parsed: " + exception.Message;
                options = null;
                return false;
            }
            finally
            {
                try
                {
                    File.Delete(fullPath);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        private bool Validate(out string error)
        {
            error = null;
            if (SchemaVersion != 1)
                error = "The unattended configuration schemaVersion must be 1.";
            else if (InstallationTarget != "windows" && InstallationTarget != "secondary")
                error = "The unattended installation target must be windows or secondary.";
            else if (!Regex.IsMatch(
                Distribution ?? string.Empty,
                "^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$"))
                error = "The unattended distribution id is invalid.";
            else if (LinuxSizeGiB < InstallationSizePolicy.MinimumFinalSizeGiB)
                error = string.Format(
                    CultureInfo.InvariantCulture,
                    "The unattended Linux size must be at least {0} GiB.",
                    InstallationSizePolicy.MinimumFinalSizeGiB);
            else if (!AccountPolicy.IsValidUsernameSyntax(LinuxUsername) ||
                AccountPolicy.IsReservedUsername(LinuxUsername))
                error = "The unattended Linux username is invalid or reserved.";
            else if (string.IsNullOrEmpty(LinuxPassword) ||
                LinuxPassword.Length < AccountPolicy.MinimumPasswordLength ||
                LinuxPassword.Length > AccountPolicy.MaximumPasswordLength)
                error = "The unattended Linux password does not satisfy the installation policy.";
            else if (!AccountPolicy.IsValidComputerName(ComputerName))
                error = "The unattended Linux computer name is invalid.";
            return error == null;
        }
    }

    public static class UnattendedWorkflow
    {
        // VNC capture retries can exceed 45 seconds before the controller can acknowledge.
        private const int AcknowledgementTimeoutSeconds = 180;
        private const int TransactionIdLength = 32;
        private const int CheckpointIdLength = 64;
        private static readonly object Sync = new object();
        private static int _sequence;
        private static string _transactionId;
        private static string _checkpointId;

        public static UnattendedOptions Current =>
            ((App)System.Windows.Application.Current).RuntimeOptions.Unattended;

        public static bool IsEnabled => Current != null;

        public static string TransactionId
        {
            get
            {
                lock (Sync)
                    return _transactionId;
            }
        }

        public static bool CheckpointIsVerified
        {
            get
            {
                lock (Sync)
                    return _checkpointId != null;
            }
        }

        internal static bool IsLowercaseHex(string value, int length)
        {
            if (value == null || value.Length != length)
                return false;
            foreach (char character in value)
            {
                if (!((character >= '0' && character <= '9') ||
                    (character >= 'a' && character <= 'f')))
                    return false;
            }
            return true;
        }

        internal static void BindTransaction(string transactionId)
        {
            if (!IsLowercaseHex(transactionId, TransactionIdLength))
                throw new ArgumentException(
                    "The installation transaction id must be 32 lowercase hexadecimal characters.",
                    nameof(transactionId));
            lock (Sync)
            {
                if (_transactionId != null &&
                    !string.Equals(_transactionId, transactionId, StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        "The unattended workflow is already bound to a different installation transaction.");
                _transactionId = transactionId;
            }
        }

        internal static bool TransactionIsBoundTo(string transactionId)
        {
            return IsLowercaseHex(transactionId, TransactionIdLength) &&
                string.Equals(TransactionId, transactionId, StringComparison.Ordinal);
        }

        internal static void BindVerifiedCheckpoint(string checkpointId)
        {
            if (!IsLowercaseHex(checkpointId, CheckpointIdLength))
                throw new ArgumentException(
                    "A verified pre-Linux checkpoint id must be 64 lowercase hexadecimal characters.",
                    nameof(checkpointId));
            lock (Sync)
            {
                if (_checkpointId != null &&
                    !string.Equals(_checkpointId, checkpointId, StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        "The unattended workflow already consumed a different verified checkpoint.");
                _checkpointId = checkpointId;
            }
        }

        internal static string BuildStatusDocument(int sequence, string stage)
        {
            string transactionId = TransactionId;
            if (transactionId == null)
                throw new InvalidOperationException(
                    "The unattended workflow has no installation transaction binding.");
            var status = new Dictionary<string, object>
            {
                ["schemaVersion"] = 1,
                ["sequence"] = sequence,
                ["stage"] = stage,
                ["transactionId"] = transactionId,
                ["updatedAtUtc"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
            };
            string checkpointId = _checkpointId;
            if (checkpointId != null)
                status["checkpointId"] = checkpointId;
            return JsonSerializer.Serialize(status);
        }

        /// <summary>
        /// Accept only a structured acknowledgement that covers this sequence and
        /// this installation transaction. A bare integer, another transaction or a
        /// malformed document does not acknowledge the stage.
        /// </summary>
        internal static bool TryReadAcknowledgement(
            string text,
            int sequence,
            out string checkpointId)
        {
            checkpointId = null;
            string transactionId = TransactionId;
            if (string.IsNullOrWhiteSpace(text) || transactionId == null)
                return false;
            try
            {
                using (JsonDocument document = JsonDocument.Parse(text))
                {
                    JsonElement root = document.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                        return false;
                    if (!root.TryGetProperty("schemaVersion", out JsonElement schema) ||
                        schema.ValueKind != JsonValueKind.Number ||
                        !schema.TryGetInt32(out int schemaVersion) || schemaVersion != 1)
                        return false;
                    if (!root.TryGetProperty("sequence", out JsonElement acknowledgedElement) ||
                        acknowledgedElement.ValueKind != JsonValueKind.Number ||
                        !acknowledgedElement.TryGetInt32(out int acknowledged) ||
                        acknowledged < sequence)
                        return false;
                    if (!root.TryGetProperty("transactionId", out JsonElement transactionElement) ||
                        transactionElement.ValueKind != JsonValueKind.String ||
                        !string.Equals(transactionElement.GetString(), transactionId,
                            StringComparison.Ordinal))
                        return false;
                    if (root.TryGetProperty("checkpointId", out JsonElement checkpointElement))
                    {
                        if (checkpointElement.ValueKind != JsonValueKind.String ||
                            !IsLowercaseHex(checkpointElement.GetString(), CheckpointIdLength))
                            return false;
                        checkpointId = checkpointElement.GetString();
                    }
                    return true;
                }
            }
            catch (JsonException)
            {
                return false;
            }
        }

        public static async Task<string> PublishStageAndWaitAsync(
            string stage,
            int timeoutSeconds = AcknowledgementTimeoutSeconds)
        {
            UnattendedOptions options = Current;
            if (options == null)
                return null;
            if (timeoutSeconds <= 0)
                throw new ArgumentOutOfRangeException(nameof(timeoutSeconds));

            int sequence;
            lock (Sync)
            {
                sequence = ++_sequence;
            }

            string document = BuildStatusDocument(sequence, stage);
            DateTime deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
            while (true)
            {
                try
                {
                    await Task.Run(() => AtomicJsonFile.Write(
                        options.StatusPath, document)).ConfigureAwait(true);
                    break;
                }
                catch (IOException ex) when (
                    ((ex.HResult & 0xFFFF) == 32 || (ex.HResult & 0xFFFF) == 33) &&
                    DateTime.UtcNow < deadline)
                {
                    // An SFTP reader can hold the old status open across several network round trips.
                    await Task.Delay(250).ConfigureAwait(true);
                }
            }
            ApplicationLogger.Write(
                string.Format(
                    CultureInfo.InvariantCulture,
                    "Unattended stage {0}: {1}",
                    sequence,
                    stage));

            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    if (File.Exists(options.AcknowledgementPath) &&
                        TryReadAcknowledgement(
                            ReadCoordinationFile(options.AcknowledgementPath).Trim(),
                            sequence,
                            out string checkpointId))
                    {
                        return checkpointId;
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
                await Task.Delay(100).ConfigureAwait(true);
            }

            throw new TimeoutException(
                "The unattended controller did not acknowledge stage " + stage +
                " for transaction " + TransactionId + ".");
        }

        private static string ReadCoordinationFile(string path)
        {
            using (var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            using (var reader = new StreamReader(stream))
            {
                return reader.ReadToEnd();
            }
        }

        public static void TryPublishFailure(string errorCode, string errorMessage)
        {
            try
            {
                UnattendedOptions options = Current;
                if (options == null)
                    return;

                int sequence;
                lock (Sync)
                {
                    sequence = ++_sequence;
                }

                string safeCode = string.IsNullOrWhiteSpace(errorCode)
                    ? "unattended-failure"
                    : errorCode.Trim();
                string safeMessage = (errorMessage ?? string.Empty)
                    .Replace("\r", " ")
                    .Replace("\n", " ")
                    .Trim();
                if (safeMessage.Length > 1024)
                    safeMessage = safeMessage.Substring(0, 1024);

                var status = new Dictionary<string, object>
                {
                    ["schemaVersion"] = 1,
                    ["sequence"] = sequence,
                    ["stage"] = "failed",
                    ["errorCode"] = safeCode,
                    ["errorMessage"] = safeMessage,
                    ["updatedAtUtc"] = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                };
                if (TransactionId != null)
                    status["transactionId"] = TransactionId;
                AtomicJsonFile.Write(options.StatusPath, JsonSerializer.Serialize(status));
                ApplicationLogger.Write(
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "Unattended terminal failure {0}: {1}",
                        sequence,
                        safeCode));
            }
            catch (Exception exception)
            {
                ApplicationLogger.WriteException(
                    "Unattended terminal failure could not be published.",
                    exception);
            }
        }

        public static void Complete()
        {
            UnattendedOptions options = Current;
            if (options == null)
                return;

            DeleteCoordinationFile(options.StatusPath);
            DeleteCoordinationFile(options.AcknowledgementPath);
            lock (Sync)
            {
                _transactionId = null;
                _checkpointId = null;
            }
            ((App)System.Windows.Application.Current)
                .RuntimeOptions.CompleteUnattendedWorkflow();
        }

        private static void DeleteCoordinationFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return;

            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
