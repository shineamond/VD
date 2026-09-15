void probe_for_multi_update(int count, int *samples)
{
    int k;
    int j = 0;

    for (k = 0; k < count; k++, j++) {
        samples[j] = k;
    }

    samples[0] = count;
}
