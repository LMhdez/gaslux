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

    /// <summary>
    /// Explicit authorization for one destructive operation. The unattended
    /// acknowledgement alone is never consent: the controller must name this
    /// transaction, the verified system disk and the destructive operation.
    /// </summary>
    public sealed class DestructiveConsent
    {
        public const string DestructiveOperation = "destructive-install";

        public string TransactionId { get; set; }
        public string Disk { get; set; }
        public string Operation { get; set; }
    }

    public static class UnattendedWorkflow
    {
        // VNC capture retries can exceed 45 seconds before the controller can acknowledge.
        private const int AcknowledgementTimeoutSeconds = 180;
        private const string InstallationStartAckSuffix = ".installation-started-ack.json";
        private const int TransactionIdLength = 32;
        private const int CheckpointIdLength = 64;
        private static readonly object Sync = new object();
        private static int _sequence;
        private static string _transactionId;
        private static string _checkpointId;
        private static DestructiveConsent _destructiveConsent;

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

        internal static string DiskConsentKey(int diskNumber, string diskUniqueId)
        {
            // ATA disks report an identity such as "ATAQEMU HARDDISK": it is
            // what the plan stores after Trim(), spaces included, so the key
            // must bind exactly that value. Control characters and an empty
            // identity still fail closed.
            string identity = (diskUniqueId ?? string.Empty).Trim();
            if (diskNumber < 0 || identity.Length < 2 || identity.Length > 255 ||
                !Regex.IsMatch(identity, "^[A-Za-z0-9][A-Za-z0-9 ._:{}-]{1,254}$"))
                throw new ArgumentException(
                    "The verified system disk identity cannot be bound to a destructive consent.",
                    nameof(diskUniqueId));
            return string.Format(
                CultureInfo.InvariantCulture, "{0}:{1}", diskNumber, identity);
        }

        internal static bool IsWellFormedConsentDisk(string disk)
        {
            return !string.IsNullOrWhiteSpace(disk) && disk.Length <= 300 &&
                Regex.IsMatch(disk, "^[0-9]{1,5}:[A-Za-z0-9][A-Za-z0-9 ._:{}-]{1,256}$");
        }

        /// <summary>
        /// Binds exactly one destructive consent for this transaction. A second
        /// binding, even with the same values, is refused so a replayed
        /// acknowledgement can never authorize a further destructive step.
        /// </summary>
        internal static void BindDestructiveConsent(DestructiveConsent consent)
        {
            if (consent == null)
                throw new ArgumentNullException(nameof(consent));
            if (!IsLowercaseHex(consent.TransactionId, TransactionIdLength) ||
                !TransactionIsBoundTo(consent.TransactionId))
                throw new InvalidOperationException(
                    "The destructive consent does not cover this installation transaction.");
            if (!string.Equals(
                consent.Operation, DestructiveConsent.DestructiveOperation, StringComparison.Ordinal))
                throw new InvalidOperationException(
                    "The destructive consent does not authorize the destructive installation operation.");
            if (!IsWellFormedConsentDisk(consent.Disk))
                throw new InvalidOperationException(
                    "The destructive consent does not name a verified system disk.");
            lock (Sync)
            {
                if (_destructiveConsent != null)
                    throw new InvalidOperationException(
                        "The unattended workflow already consumed a destructive consent.");
                _destructiveConsent = new DestructiveConsent
                {
                    TransactionId = consent.TransactionId,
                    Disk = consent.Disk,
                    Operation = consent.Operation
                };
            }
        }

        internal static bool HasDestructiveConsent
        {
            get
            {
                lock (Sync)
                    return _destructiveConsent != null;
            }
        }

        internal static bool ConsentAuthorizes(
            DestructiveConsent consent,
            int diskNumber,
            string diskUniqueId)
        {
            if (consent == null || diskUniqueId == null)
                return false;
            string diskKey;
            try
            {
                diskKey = DiskConsentKey(diskNumber, diskUniqueId);
            }
            catch (ArgumentException)
            {
                return false;
            }
            return string.Equals(
                    consent.TransactionId, TransactionId, StringComparison.Ordinal) &&
                string.Equals(
                    consent.Operation, DestructiveConsent.DestructiveOperation, StringComparison.Ordinal) &&
                string.Equals(consent.Disk, diskKey, StringComparison.Ordinal);
        }

        /// <summary>
        /// The plan may execute only when the single consumed consent covers this
        /// plan id and the plan's own verified system disk.
        /// </summary>
        internal static bool PlanIsAuthorized(string planId, int diskNumber, string diskUniqueId)
        {
            if (!IsEnabled || planId == null)
                return false;
            DestructiveConsent consent;
            lock (Sync)
                consent = _destructiveConsent;
            return consent != null &&
                string.Equals(planId, TransactionId, StringComparison.Ordinal) &&
                ConsentAuthorizes(consent, diskNumber, diskUniqueId);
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
            return TryReadAcknowledgement(text, sequence, out checkpointId, out _);
        }

        internal static bool TryReadAcknowledgement(
            string text,
            int sequence,
            out string checkpointId,
            out DestructiveConsent consent)
        {
            checkpointId = null;
            consent = null;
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
                    if (root.TryGetProperty("consent", out JsonElement consentElement))
                    {
                        if (consentElement.ValueKind != JsonValueKind.Object)
                            return false;
                        if (!consentElement.TryGetProperty("transactionId", out JsonElement consentTransaction) ||
                            consentTransaction.ValueKind != JsonValueKind.String ||
                            !string.Equals(consentTransaction.GetString(), transactionId,
                                StringComparison.Ordinal))
                            return false;
                        if (!consentElement.TryGetProperty("disk", out JsonElement consentDisk) ||
                            consentDisk.ValueKind != JsonValueKind.String ||
                            !IsWellFormedConsentDisk(consentDisk.GetString()))
                            return false;
                        if (!consentElement.TryGetProperty("operation", out JsonElement consentOperation) ||
                            consentOperation.ValueKind != JsonValueKind.String ||
                            !string.Equals(consentOperation.GetString(),
                                DestructiveConsent.DestructiveOperation, StringComparison.Ordinal))
                            return false;
                        consent = new DestructiveConsent
                        {
                            TransactionId = consentTransaction.GetString(),
                            Disk = consentDisk.GetString(),
                            Operation = consentOperation.GetString()
                        };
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
            StageWaiter waiter = await PublishStageAsync(stage, timeoutSeconds).ConfigureAwait(true);
            if (waiter == null)
                return null;
            AcknowledgementResult result =
                await waiter.WaitAsync(requireConsent: false).ConfigureAwait(true);
            if (stage == "installation-started")
                waiter.TryPublishInstallationStartAcknowledged();
            return result.CheckpointId;
        }

        /// <summary>
        /// Publishes the warning stage and accepts only an acknowledgement that
        /// also carries an explicit destructive consent for this transaction.
        /// An acknowledgement without consent does not release the dialog.
        /// </summary>
        internal static async Task<DestructiveConsent> PublishDestructiveConsentStageAsync(
            string stage,
            int timeoutSeconds = AcknowledgementTimeoutSeconds)
        {
            StageWaiter waiter = await PublishStageAsync(stage, timeoutSeconds).ConfigureAwait(true);
            if (waiter == null)
                throw new InvalidOperationException(
                    "The unattended workflow is not enabled for this process.");
            AcknowledgementResult result =
                await waiter.WaitAsync(requireConsent: true).ConfigureAwait(true);
            return result.Consent;
        }

        private sealed class StageWaiter
        {
            private readonly UnattendedOptions _options;
            private readonly int _sequence;
            private readonly DateTime _deadline;
            private readonly string _stage;

            internal StageWaiter(
                UnattendedOptions options, int sequence, DateTime deadline, string stage)
            {
                _options = options;
                _sequence = sequence;
                _deadline = deadline;
                _stage = stage;
            }

            internal async Task<AcknowledgementResult> WaitAsync(bool requireConsent)
            {
                while (DateTime.UtcNow < _deadline)
                {
                    try
                    {
                        if (File.Exists(_options.AcknowledgementPath) &&
                            TryReadAcknowledgement(
                                ReadCoordinationFile(_options.AcknowledgementPath).Trim(),
                                _sequence,
                                out string checkpointId,
                                out DestructiveConsent consent) &&
                            (!requireConsent || consent != null))
                        {
                            return new AcknowledgementResult(checkpointId, consent);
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
                    (requireConsent
                        ? "The unattended controller did not authorize the destructive operation for stage "
                        : "The unattended controller did not acknowledge stage ") + _stage +
                    " for transaction " + TransactionId + ".");
            }

            internal void TryPublishInstallationStartAcknowledged()
            {
                try
                {
                    AtomicJsonFile.Write(
                        _options.StatusPath + InstallationStartAckSuffix,
                        JsonSerializer.Serialize(new
                        {
                            schemaVersion = 1,
                            sequence = _sequence,
                            transactionId = TransactionId
                        }));
                }
                catch (IOException)
                {
                    // This diagnostic must not be required to proceed after a valid ACK.
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        private sealed class AcknowledgementResult
        {
            internal AcknowledgementResult(string checkpointId, DestructiveConsent consent)
            {
                CheckpointId = checkpointId;
                Consent = consent;
            }

            internal string CheckpointId { get; }
            internal DestructiveConsent Consent { get; }
        }

        private static async Task<StageWaiter> PublishStageAsync(
            string stage,
            int timeoutSeconds)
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

            return new StageWaiter(options, sequence, deadline, stage);
        }

        /// <summary>
        /// Ends the product process after the controller accepted reboot-ready. Windows
        /// can then shut down at once; no interactive dialog keeps the session open.
        /// </summary>
        public static void RequestProcessExit()
        {
            System.Windows.Application application = System.Windows.Application.Current;
            if (application == null)
                return;
            application.Dispatcher.BeginInvoke(
                new Action(() => application.Shutdown(0)),
                System.Windows.Threading.DispatcherPriority.Background);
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
            DeleteCoordinationFile(options.StatusPath + InstallationStartAckSuffix);
            lock (Sync)
            {
                _transactionId = null;
                _checkpointId = null;
                _destructiveConsent = null;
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
