struct ProbeNode {
    int value;
    struct ProbeNode *next;
};

int probe_pointer_access(struct ProbeNode *node) {
    int value = node->value;
    if (node->next != 0) {
        value += node->next->value;
    }
    return value;
}
