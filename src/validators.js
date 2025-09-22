// src/validators.js
import { z } from "zod";

export const loginSchema = z.object({
  username: z.string().min(1),
  password: z.string().min(1),
});

export const productCreateSchema = z.object({
  name: z.string().min(1),
  category: z.string().optional(),
  price: z.preprocess((v) => Number(v), z.number().nonnegative()),
  stock: z.preprocess((v) => Number(v), z.number().int().nonnegative()),
  description: z.string().optional(),
  is_active: z.boolean().optional(),
});

export const productPatchSchema = z.object({
  name: z.string().optional(),
  category: z.string().optional(),
  price: z.preprocess((v) => (v == null ? v : Number(v)), z.number().nonnegative().optional()),
  stock: z.preprocess((v) => (v == null ? v : Number(v)), z.number().int().nonnegative().optional()),
  description: z.string().optional(),
  is_active: z.boolean().optional(),
});

export const orderCreateSchema = z.object({
  items: z.array(
    z.object({
      product_id: z.string().min(1),
      quantity: z.preprocess((v) => Number(v), z.number().int().positive()),
    })
  ).min(1),
  address: z.object({
    street: z.string(),
    city: z.string(),
    postal_code: z.string().optional(),
    country: z.string(),
  }),
  seller_id: z.string().optional(),
});
