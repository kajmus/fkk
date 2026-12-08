#ifndef COMMON_OPS_H
#define COMMON_OPS_H

#include <stdint.h>
#include "../common/event.h"

const char *op_to_str(uint32_t op);
int parse_op_mask(const char *arg, uint32_t *mask);

#endif