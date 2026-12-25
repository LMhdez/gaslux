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

        [TestInitialize]
        public void ResetBinding()
        {
            SetStatic("_transactionId", null);
            SetStatic("_checkpointId", null);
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
        public void AcknowledgementWithoutABoundTransactionIsNeverAccepted()
        {
            Assert.IsFalse(UnattendedWorkflow.TryReadAcknowledgement(
                "{\"schemaVersion\":1,\"sequence\":1,\"transactionId\":\"" +
                TransactionId + "\"}", 1, out _));
        }
    }
}
