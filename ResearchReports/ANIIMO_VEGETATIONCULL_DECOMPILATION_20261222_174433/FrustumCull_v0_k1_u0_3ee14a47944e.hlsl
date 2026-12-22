// ---- Created with 3Dmigoto v1.2.45 on Tue Dec 22 17:44:12 2026
cbuffer cb2 : register(b2)
{
  float4 cb2[2];
}

cbuffer cb1 : register(b1)
{
  float4 cb1[19];
}

cbuffer cb0 : register(b0)
{
  float4 cb0[3];
}




// 3Dmigoto declarations
#define cmp -
Texture1D<float4> IniParams : register(t120);
Texture2D<float4> StereoParams : register(t125);


void main()
{
  const float4 icb[] = { { 1.000000, 0, 0, 0},
                              { 0, 1.000000, 0, 0},
                              { 0, 0, 1.000000, 0},
                              { 0, 0, 0, 1.000000},
                              { 0, 1, 0, 0},
                              { 2, 3, 0, 0},
                              { 0, 2, 0, 0},
                              { 1, 3, 0, 0},
                              { 4, 5, 0, 0},
                              { 6, 7, 0, 0},
                              { 4, 6, 0, 0},
                              { 5, 7, 0, 0},
                              { 0, 4, 0, 0},
                              { 1, 5, 0, 0},
                              { 2, 6, 0, 0},
                              { 3, 7, 0, 0} };
// Needs manual fix for instruction: 
// unknown dcl_: dcl_resource_structured t0, 64
// Needs manual fix for instruction: 
// unknown dcl_: dcl_uav_structured u0, 4
// Needs manual fix for instruction: 
// unknown dcl_: dcl_uav_structured u1, 4
// Needs manual fix for instruction: 
// unknown dcl_: dcl_uav_structured u2, 4
// Needs manual fix for instruction: 
// unknown dcl_: dcl_uav_structured u3, 4
  float4 r0,r1,r2,r3,r4,r5,r6,r7,r8;
  uint4 bitmask, uiDest;
  float4 fDest;

  float4 x0[8];
// Needs manual fix for instruction: 
// unknown dcl_: dcl_thread_group 128, 1, 1
  r0.x = cmp((uint)vThreadID.x < asuint(cb1[0].x));
  if (r0.x != 0) {
  // Missing reflection info for shader. No names possible.
  // Known bad code for instruction (needs manual fix):
    ld_structured_indexable(structured_buffer, stride=64)(mixed,mixed,mixed,mixed) r0.xyz, vThreadID.x, l(0), t0.xyzx
  r0.x = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r0.y = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r0.z = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  // Missing reflection info for shader. No names possible.
  // Known bad code for instruction (needs manual fix):
    ld_structured_indexable(structured_buffer, stride=64)(mixed,mixed,mixed,mixed) r1.xyz, vThreadID.x, l(16), t0.xyzx
  r1.x = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r1.y = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r1.z = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  // Missing reflection info for shader. No names possible.
  // Known bad code for instruction (needs manual fix):
    ld_structured_indexable(structured_buffer, stride=64)(mixed,mixed,mixed,mixed) r2.xyz, vThreadID.x, l(32), t0.xyzx
  r2.x = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r2.y = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r2.z = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  // Missing reflection info for shader. No names possible.
  // Known bad code for instruction (needs manual fix):
    ld_structured_indexable(structured_buffer, stride=64)(mixed,mixed,mixed,mixed) r3.xyz, vThreadID.x, l(48), t0.xyzx
  r3.x = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r3.y = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
  r3.z = no_StructuredBufferName[no_srcAddressRegister].no_srcByteOffsetName.swiz;
    r4.x = r0.x;
    r4.y = r1.x;
    r4.z = r2.x;
    r4.w = r3.x;
    r5.xyz = cb1[11].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r7.x = r0.y;
    r7.y = r1.y;
    r7.z = r2.y;
    r7.w = r3.y;
    r6.y = dot(r7.xyzw, r5.xyzw);
    r2.x = r0.z;
    r2.y = r1.z;
    r2.w = r3.z;
    r6.z = dot(r2.xyzw, r5.xyzw);
    r0.xyz = cb1[4].xyz * r6.yyy;
    r0.xyz = cb1[3].xyz * r6.xxx + r0.xyz;
    r0.xyz = cb1[5].xyz * r6.zzz + r0.xyz;
    r0.xyz = cb1[6].xyz + r0.xyz;
    x0[0].xyz = r0.xyz;
    r1.xyz = cb1[12].xyz;
    r1.w = 1;
    r5.x = dot(r4.xyzw, r1.xyzw);
    r5.y = dot(r7.xyzw, r1.xyzw);
    r5.z = dot(r2.xyzw, r1.xyzw);
    r1.xyz = r6.xyz + r5.xyz;
    r6.xyz = cb1[4].xyz * r5.yyy;
    r5.xyw = cb1[3].xyz * r5.xxx + r6.xyz;
    r5.xyz = cb1[5].xyz * r5.zzz + r5.xyw;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[1].xyz = r5.xyz;
    r5.xyz = cb1[13].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r6.y = dot(r7.xyzw, r5.xyzw);
    r6.z = dot(r2.xyzw, r5.xyzw);
    r1.xyz = r6.xyz + r1.xyz;
    r5.xyz = cb1[4].xyz * r6.yyy;
    r5.xyz = cb1[3].xyz * r6.xxx + r5.xyz;
    r5.xyz = cb1[5].xyz * r6.zzz + r5.xyz;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[2].xyz = r5.xyz;
    r5.xyz = cb1[14].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r6.y = dot(r7.xyzw, r5.xyzw);
    r6.z = dot(r2.xyzw, r5.xyzw);
    r1.xyz = r6.xyz + r1.xyz;
    r5.xyz = cb1[4].xyz * r6.yyy;
    r5.xyz = cb1[3].xyz * r6.xxx + r5.xyz;
    r5.xyz = cb1[5].xyz * r6.zzz + r5.xyz;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[3].xyz = r5.xyz;
    r5.xyz = cb1[15].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r6.y = dot(r7.xyzw, r5.xyzw);
    r6.z = dot(r2.xyzw, r5.xyzw);
    r1.xyz = r6.xyz + r1.xyz;
    r5.xyz = cb1[4].xyz * r6.yyy;
    r5.xyz = cb1[3].xyz * r6.xxx + r5.xyz;
    r5.xyz = cb1[5].xyz * r6.zzz + r5.xyz;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[4].xyz = r5.xyz;
    r5.xyz = cb1[16].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r6.y = dot(r7.xyzw, r5.xyzw);
    r6.z = dot(r2.xyzw, r5.xyzw);
    r1.xyz = r6.xyz + r1.xyz;
    r5.xyz = cb1[4].xyz * r6.yyy;
    r5.xyz = cb1[3].xyz * r6.xxx + r5.xyz;
    r5.xyz = cb1[5].xyz * r6.zzz + r5.xyz;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[5].xyz = r5.xyz;
    r5.xyz = cb1[17].xyz;
    r5.w = 1;
    r6.x = dot(r4.xyzw, r5.xyzw);
    r6.y = dot(r7.xyzw, r5.xyzw);
    r6.z = dot(r2.xyzw, r5.xyzw);
    r1.xyz = r6.xyz + r1.xyz;
    r5.xyz = cb1[4].xyz * r6.yyy;
    r5.xyz = cb1[3].xyz * r6.xxx + r5.xyz;
    r5.xyz = cb1[5].xyz * r6.zzz + r5.xyz;
    r5.xyz = cb1[6].xyz + r5.xyz;
    x0[6].xyz = r5.xyz;
    r6.xyz = cb1[18].xyz;
    r6.w = 1;
    r4.x = dot(r4.xyzw, r6.xyzw);
    r4.y = dot(r7.xyzw, r6.xyzw);
    r4.z = dot(r2.xyzw, r6.xyzw);
    r1.xyz = r4.xyz + r1.xyz;
    r2.xyz = cb1[4].xyz * r4.yyy;
    r2.xyz = cb1[3].xyz * r4.xxx + r2.xyz;
    r2.xyz = cb1[5].xyz * r4.zzz + r2.xyz;
    r2.xyz = cb1[6].xyz + r2.xyz;
    x0[7].xyz = r2.xyz;
    r1.xyz = r1.xyz * float3(0.125,0.125,0.125) + -cb1[1].xyz;
    r0.w = dot(r1.xyz, r1.xyz);
    r0.xyz = -r5.xyz + r0.xyz;
    r0.x = dot(r0.xyz, r0.xyz);
    r0.xw = sqrt(r0.xw);
    r0.x = -r0.x * 0.5 + r0.w;
    r1.w = -1;
    r2.w = -1;
    r0.yzw = float3(1,1,1);
    r3.w = 0;
    r4.xyz = float3(-1,-1,0);
    while (true) {
      r4.w = cmp((int)r4.z >= 12);
      if (r4.w != 0) break;
      r4.w = icb[r4.z+4].x;
      r5.xyz = x0[r4.w+0].xyz;
      r4.w = icb[r4.z+4].y;
      r6.xyz = x0[r4.w+0].xyz;
      r4.w = cmp(-cb1[1].w >= r5.z);
      r5.w = cmp(-cb1[1].w >= r6.z);
      r4.w = r4.w ? r5.w : 0;
      r5.w = cmp(r5.z >= -cb1[1].w);
      r7.x = cmp(r6.z >= -cb1[1].w);
      r5.w = r5.w ? r7.x : 0;
      r6.w = ~(int)r5.w;
      r7.x = cmp(-cb1[1].w < r5.z);
      r7.x = (int)r7.x ? r5.x : r6.x; r8.x = (int)r7.x ? r6.x : r5.x;
      r7.y = (int)r7.x ? r5.y : r6.y; r8.y = (int)r7.x ? r6.y : r5.y;
      r7.z = (int)r7.x ? r5.z : r6.z; r8.z = (int)r7.x ? r6.z : r5.z;
      r7.w = cb1[1].w + r8.z;
      r8.w = r8.z + -r7.z;
      r7.w = r7.w / r8.w;
      r7.xyz = -r8.xyz + r7.xyz;
      r1.xyz = r7.www * r7.xyz + r8.xyz;
      r7.xyzw = r5.wwww ? r6.xyzw : r1.xyzw;
      r2.xyz = r6.xyz;
      r6.xyzw = r4.wwww ? r2.xyzw : r7.xyzw;
      if (r6.w != 0) {
        r1.x = (int)r4.w | (int)r5.w;
        r1.xyz = r1.xxx ? r5.xyz : r8.xyz;
        r5.xyzw = cb1[8].xyzw * r1.yyyy;
        r5.xyzw = cb1[7].xyzw * r1.xxxx + r5.xyzw;
        r5.xyzw = cb1[9].xyzw * r1.zzzz + r5.xyzw;
        r5.xyzw = cb1[10].xyzw + r5.xyzw;
        r1.xyz = r5.xyz / r5.www;
        r5.xyzw = cb1[8].xyzw * r6.yyyy;
        r5.xyzw = cb1[7].xyzw * r6.xxxx + r5.xyzw;
        r5.xyzw = cb1[9].xyzw * r6.zzzz + r5.xyzw;
        r5.xyzw = cb1[10].xyzw + r5.xyzw;
        r2.xyz = r5.xyz / r5.www;
        r5.xy = min(r1.xy, r0.yz);
        r0.yz = min(r5.xy, r2.xy);
        r1.xy = max(r1.xy, r4.xy);
        r4.xy = max(r2.xy, r1.xy);
        r1.x = min(r1.z, r0.w);
        r0.w = min(r2.z, r1.x);
        r1.x = max(r1.z, r3.w);
        r3.w = max(r2.z, r1.x);
      }
      r4.z = (int)r4.z + 1;
    }
    r1.x = cmp(r0.x < cb2[1].x);
    r1.y = cmp(r0.x < cb1[0].z);
    r1.xy = r1.xy ? float2(0,0) : 0;
    r0.yz = cmp(r0.yz < float2(1,1));
    r0.yz = r0.yz ? float2(0,0) : 0;
    r0.y = (int)r0.y * (int)r1.y;
    r0.y = (int)r0.z * (int)r0.y;
    r1.yz = cmp(float2(-1,-1) < r4.xy);
    r1.yz = r1.yz ? float2(0,0) : 0;
    r0.y = (int)r0.y * (int)r1.y;
    r0.y = (int)r1.z * (int)r0.y;
    r0.z = cmp(r0.w < 1);
    r0.z = r0.z ? 0.000000 : 0;
    r0.y = (int)r0.z * (int)r0.y;
    r0.z = cmp(0 < r3.w);
    r0.z = r0.z ? 0.000000 : 0;
    r0.y = (int)r0.z * (int)r0.y;
    r0.y = (int)r0.y * (int)r1.x;
    r0.z = saturate(r0.x / cb2[1].x);
    r0.z = 8 * r0.z;
    r0.w = floor(r0.z);
    r0.w = (int)r0.w;
    r0.w = min(7, (int)r0.w);
    r1.x = (int)r0.w + 1;
    r1.x = min(7, (int)r1.x);
    r1.y = (int)r0.w & 3;
    r0.w = (uint)r0.w >> 2;
    r0.w = dot(cb0[r0.w+0].xyzw, icb[r1.y+0].xyzw);
    r1.y = (int)r1.x & 3;
    r1.x = (uint)r1.x >> 2;
    r1.x = dot(cb0[r1.x+0].xyzw, icb[r1.y+0].xyzw);
    r0.z = frac(r0.z);
    r1.x = r1.x + -r0.w;
    r0.z = r0.z * r1.x + r0.w;
    r0.z = cb0[2].x * r0.z;
    r1.xyz = float3(0.103100002,0.103100002,0.103100002) * r3.xyz;
    r1.xyz = frac(r1.xyz);
    r2.xyz = float3(33.3300018,33.3300018,33.3300018) + r1.yzx;
    r0.w = dot(r1.xyz, r2.xyz);
    r1.xyz = r1.xyz + r0.www;
    r0.w = r1.x + r1.y;
    r0.w = r0.w * r1.z;
    r0.w = frac(r0.w);
    r0.z = cmp(r0.z >= r0.w);
    r0.z = r0.z ? 0.000000 : 0;
    r0.y = (int)r0.z * (int)r0.y;
    if (r0.y != 0) {
      r0.y = asint(cb2[1].y) + -1;
      r1.y = 0;
      r0.zw = float2(0,0);
      r1.z = 0;
      while (true) {
        r1.w = cmp((int)r0.w >= (int)r0.y);
        r1.z = 0;
        if (r1.w != 0) break;
        r1.w = dot(cb2[0].xyzw, icb[r0.w+0].xyzw);
        r1.w = cmp(r0.x < r1.w);
        if (r1.w != 0) {
          r0.z = r0.w;
          r1.z = -1;
          break;
        }
        r1.x = (int)r0.w + 1;
        r0.zw = r1.yx;
        r1.z = r1.w;
      }
      r0.x = r1.z ? r0.z : r0.y;
      if (r0.x == 0) {
        // Needs manual fix for instruction:
            imm_atomic_alloc r1.x, u0
        InterlockedExchange ?(dest, value, orig_value);
        [r1.x].0 = u0.x;
      } else {
        r0.y = cmp((int)r0.x == 1);
        if (r0.y != 0) {
          // Needs manual fix for instruction:
                imm_atomic_alloc r1.x, u1
          InterlockedExchange ?(dest, value, orig_value);
          [r1.x].0 = u1.x;
        } else {
          r0.y = cmp((int)r0.x == 2);
          if (r0.y != 0) {
            // Needs manual fix for instruction:
                    imm_atomic_alloc r1.x, u2
            InterlockedExchange ?(dest, value, orig_value);
            [r1.x].0 = u2.x;
          } else {
            r0.x = cmp((int)r0.x == 3);
            if (r0.x != 0) {
              // Needs manual fix for instruction:
                        imm_atomic_alloc r0.x, u3
              InterlockedExchange ?(dest, value, orig_value);
              [r0.x].0 = u3.x;
            }
          }
        }
      }
    }
  }
  return;
}