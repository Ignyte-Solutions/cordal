import { z } from "zod";

export const deviceTypeSchema = z.enum([
  "personal",
  "temporary_agent_vm",
  "server_remote_dev_box",
]);

export type DeviceType = z.infer<typeof deviceTypeSchema>;
