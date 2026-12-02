-- CreateTable
CREATE TABLE "McpToolContract" (
    "id" TEXT NOT NULL,
    "mcpServer" TEXT NOT NULL,
    "toolName" TEXT NOT NULL,
    "descriptionHash" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "changeCount" INTEGER NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "McpToolContract_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditLog" (
    "id" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "userId" TEXT,
    "userEmail" TEXT,
    "action" TEXT NOT NULL,
    "targetType" TEXT,
    "targetId" TEXT,
    "outcome" TEXT NOT NULL DEFAULT 'success',
    "detail" JSONB,
    "sourceIp" TEXT,

    CONSTRAINT "AuditLog_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "McpToolContract_mcpServer_toolName_key" ON "McpToolContract"("mcpServer", "toolName");

-- CreateIndex
CREATE INDEX "AuditLog_at_idx" ON "AuditLog"("at");

-- CreateIndex
CREATE INDEX "AuditLog_userEmail_at_idx" ON "AuditLog"("userEmail", "at");

-- CreateIndex
CREATE INDEX "McpEvent_activityName_createdAt_idx" ON "McpEvent"("activityName", "createdAt");

-- CreateIndex
CREATE INDEX "McpEvent_toolName_idx" ON "McpEvent"("toolName");
