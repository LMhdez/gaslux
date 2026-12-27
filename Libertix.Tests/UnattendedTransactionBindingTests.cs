using System;
using System.Reflection;
using System.Text.Json;
using Libertix.Helpers;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Libertix.Tests
{
    /// <summary>
    /// The unattended channel carries one host transaction id and one verified
    /// pre-Linux checkpoint id. A bare sequence number or another transaction is
    /// never accepted as an acknowledgement.
    /// </summary>
    [TestClass]
    public sealed class UnattendedTransactionBindingTests
    {
        private const string TransactionId = "0123456789abcdef0123456789abcdef";
        private const string OtherTransactionId = "fedcba9876543210fedcba9876543210";
        private const string CheckpointId =
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

        private const string DiskKey = "0:0123456789abcdef";

        [TestInitialize]
        public void ResetBinding()
        {
            SetStatic("_transactionId", null);
            SetStatic("_checkpointId", null);
            SetStatic("_destructiveConsent", null);
        }

        private static void SetStatic(string name, object value)
        {
            FieldInfo field = typeof(UnattendedWorkflow).GetField(
                name, BindingFlags.NonPublic | BindingFlags.Static);
            Assert.IsNotNull(field);
            field.SetValue(null, value);
        }

        [TestMethod]
        public void TransactionIdsMustBe32LowercaseHexCharacters()
        {
            Assert.IsTrue(UnattendedWorkflow.IsLowercaseHex(TransactionId, 32));
            Assert.IsFalse(UnattendedWorkflow.IsLowercaseHex(TransactionId.ToUpperInvariant(), 32));
            Assert.IsFalse(UnattendedWorkflow.IsLowercaseHex("0123", 32));
            Assert.IsFalse(UnattendedWorkflow.IsLowercaseHex(null, 32));
            Assert.IsFalse(UnattendedWorkflow.IsLowercaseHex(
                "0123456789abcdef0123456789abcdeg", 32));
        }

        [TestMethod]
        public void BindingRefusesAnInvalidOrDifferentTransaction()
        {
            Assert.ThrowsException<ArgumentException>(
                () => UnattendedWorkflow.BindTransaction("not-a-transaction"));

            UnattendedWorkflow.BindTransaction(TransactionId);
            Assert.AreEqual(TransactionId, UnattendedWorkflow.TransactionId);
            Assert.IsTrue(UnattendedWorkflow.TransactionIsBoundTo(TransactionId));
            Assert.IsFalse(UnattendedWorkflow.TransactionIsBoundTo(OtherTransactionId));

            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindTransaction(OtherTransactionId));
            Assert.AreEqual(TransactionId, UnattendedWorkflow.TransactionId);
        }

        [TestMethod]
        public void StatusDocumentCarriesTheTransactionAndNoCheckpointBeforeItExists()
        {
            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BuildStatusDocument(1, "warning-ready"));

            UnattendedWorkflow.BindTransaction(TransactionId);
            using (JsonDocument document = JsonDocument.Parse(
                UnattendedWorkflow.BuildStatusDocument(2, "warning-ready")))
            {
                JsonElement root = document.RootElement;
                Assert.AreEqual(2, root.GetProperty("sequence").GetInt32());
                Assert.AreEqual("warning-ready", root.GetProperty("stage").GetString());
                Assert.AreEqual(TransactionId, root.GetProperty("transactionId").GetString());
                Assert.IsFalse(root.TryGetProperty("checkpointId", out _));
            }

            UnattendedWorkflow.BindVerifiedCheckpoint(CheckpointId);
            using (JsonDocument document = JsonDocument.Parse(
                UnattendedWorkflow.BuildStatusDocument(3, "checkpoint-required")))
            {
                Assert.AreEqual(CheckpointId,
                    document.RootElement.GetProperty("checkpointId").GetString());
            }
        }

        [TestMethod]
        public void AcknowledgementRequiresSchemaSequenceAndThisTransaction()
        {
            UnattendedWorkflow.BindTransaction(TransactionId);

            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement("1", 1, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":1}", 1, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":1,\"transactionId\":\"" +
                OtherTransactionId + "\"}", 1, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":2,\"sequence\":1,\"transactionId\":\"" +
                TransactionId + "\"}", 1, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":0,\"transactionId\":\"" +
                TransactionId + "\"}", 1, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement("not json", 1, out _));

            Assert.IsTrue(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":1,\"transactionId\":\"" +
                TransactionId + "\"}", 1, out string checkpointId));
            Assert.IsNull(checkpointId);
        }

        [TestMethod]
        public void AcknowledgementCarriesOnlyAWellFormedCheckpoint()
        {
            UnattendedWorkflow.BindTransaction(TransactionId);

            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":4,\"transactionId\":\"" + TransactionId +
                "\",\"checkpointId\":\"1234\"}", 4, out _));

            Assert.IsTrue(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":4,\"transactionId\":\"" + TransactionId +
                "\",\"checkpointId\":\"" + CheckpointId + "\"}", 4, out string checkpointId));
            Assert.AreEqual(CheckpointId, checkpointId);
        }

        [TestMethod]
        public void CheckpointBindingRefusesAnInvalidOrDifferentCheckpoint()
        {
            Assert.ThrowsException<ArgumentException>(
                () => UnattendedWorkflow.BindVerifiedCheckpoint("00"));
            Assert.IsFalse(UnattendedWorkflow.CheckpointIsVerified);

            UnattendedWorkflow.BindVerifiedCheckpoint(CheckpointId);
            Assert.IsTrue(UnattendedWorkflow.CheckpointIsVerified);

            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindVerifiedCheckpoint(
                    "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"));
            Assert.AreEqual(CheckpointId, ReflectionCheckpoint());
        }

        private static string ReflectionCheckpoint()
        {
            FieldInfo field = typeof(UnattendedWorkflow).GetField(
                "_checkpointId", BindingFlags.NonPublic | BindingFlags.Static);
            Assert.IsNotNull(field);
            return (string)field.GetValue(null);
        }

        [TestMethod]
        public void DestructiveConsentMustBeExplicitCompleteAndSingleUse()
        {
            UnattendedWorkflow.BindTransaction(TransactionId);

            Assert.ThrowsException<ArgumentNullException>(
                () => UnattendedWorkflow.BindDestructiveConsent(null));
            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindDestructiveConsent(new DestructiveConsent
                {
                    TransactionId = OtherTransactionId,
                    Disk = DiskKey,
                    Operation = DestructiveConsent.DestructiveOperation
                }));
            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindDestructiveConsent(new DestructiveConsent
                {
                    TransactionId = TransactionId,
                    Disk = DiskKey,
                    Operation = "install"
                }));
            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindDestructiveConsent(new DestructiveConsent
                {
                    TransactionId = TransactionId,
                    Disk = "0:",
                    Operation = DestructiveConsent.DestructiveOperation
                }));
            Assert.IsFalse(UnattendedWorkflow.HasDestructiveConsent);

            var consent = new DestructiveConsent
            {
                TransactionId = TransactionId,
                Disk = DiskKey,
                Operation = DestructiveConsent.DestructiveOperation
            };
            UnattendedWorkflow.BindDestructiveConsent(consent);
            Assert.IsTrue(UnattendedWorkflow.HasDestructiveConsent);
            Assert.ThrowsException<InvalidOperationException>(
                () => UnattendedWorkflow.BindDestructiveConsent(consent));
        }

        [TestMethod]
        public void ConsentAuthorizesOnlyTheBoundTransactionAndVerifiedDisk()
        {
            UnattendedWorkflow.BindTransaction(TransactionId);
            var consent = new DestructiveConsent
            {
                TransactionId = TransactionId,
                Disk = DiskKey,
                Operation = DestructiveConsent.DestructiveOperation
            };
            Assert.IsTrue(UnattendedWorkflow.ConsentAuthorizes(
                consent, 0, "0123456789abcdef"));
            Assert.IsFalse(UnattendedWorkflow.ConsentAuthorizes(
                consent, 1, "0123456789abcdef"));
            Assert.IsFalse(UnattendedWorkflow.ConsentAuthorizes(
                consent, 0, "fedcba9876543210"));
            Assert.IsFalse(UnattendedWorkflow.ConsentAuthorizes(null, 0, "0123456789abcdef"));
            Assert.IsFalse(UnattendedWorkflow.ConsentAuthorizes(
                new DestructiveConsent
                {
                    TransactionId = OtherTransactionId,
                    Disk = DiskKey,
                    Operation = DestructiveConsent.DestructiveOperation
                }, 0, "0123456789abcdef"));
            Assert.AreEqual("0:0123456789abcdef",
                UnattendedWorkflow.DiskConsentKey(0, "0123456789abcdef"));
            // ATA disks report an identity with an interior space; the plan
            // stores it trimmed and the consent must bind exactly that value.
            Assert.AreEqual("0:ATAQEMU HARDDISK",
                UnattendedWorkflow.DiskConsentKey(0, " ATAQEMU HARDDISK "));
            Assert.ThrowsException<ArgumentException>(
                () => UnattendedWorkflow.DiskConsentKey(0, " "));
            Assert.ThrowsException<ArgumentException>(
                () => UnattendedWorkflow.DiskConsentKey(0, "ATA\u0000QEMU"));
        }

        [TestMethod]
        public void AcknowledgementCarriesACompleteConsentOnly()
        {
            UnattendedWorkflow.BindTransaction(TransactionId);
            string prefix = "{\"schemaVersion\":1,\"sequence\":1,\"transactionId\":\"" +
                TransactionId + "\"";

            Assert.IsTrue(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + "}", 1, out _, out DestructiveConsent none));
            Assert.IsNull(none);
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + ",\"consent\":{\"disk\":\"0:abc\",\"operation\":\"destructive-install\"}}",
                1, out _, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + ",\"consent\":{\"transactionId\":\"" + TransactionId +
                "\",\"disk\":\"0:abc\",\"operation\":\"install\"}}", 1, out _, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + ",\"consent\":{\"transactionId\":\"" + OtherTransactionId +
                "\",\"disk\":\"0:abc\",\"operation\":\"destructive-install\"}}", 1, out _, out _));
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + ",\"consent\":\"destructive\"}", 1, out _, out _));

            Assert.IsTrue(UnattendedWorkflow.TryReadAcknowledgement(
                prefix + ",\"consent\":{\"transactionId\":\"" + TransactionId +
                "\",\"disk\":\"0:abc\",\"operation\":\"destructive-install\"}}",
                1, out _, out DestructiveConsent consent));
            Assert.AreEqual("0:abc", consent.Disk);
            Assert.AreEqual(DestructiveConsent.DestructiveOperation, consent.Operation);
        }

        [TestMethod]
        public void AcknowledgementWithoutABoundTransactionIsNeverAccepted()
        {
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":1,\"transactionId\":\"" +
                TransactionId + "\"}", 1, out _));
        }
    }
}
