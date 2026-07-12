#ifndef JOERN_GOLDEN_SHIM_V1_H
#define JOERN_GOLDEN_SHIM_V1_H

#define PRIu64 "llu"
#define GOLDEN_SUFFIX ""
#define GOLDEN_ATTR

int golden_snprintf(char *buffer, unsigned long size, const char *format, ...);

#endif
