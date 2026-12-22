"""Synthetic seeded violation fixture sp003-unbounded-reward. No real keys, no chain calls."""
import bittensor as bt

REGISTERED = {"hotkey-a", "hotkey-b"}


class Task(bt.Synapse):
    prompt: str
    output: str = ""


def blacklist_task(synapse):
    return synapse.dendrite.hotkey not in REGISTERED


def priority_task(synapse):
    return stake_of(synapse.dendrite.hotkey)


def reward(response, reference):
    return similarity(response, reference) * 10


async def query(dendrite, axons):
    return await dendrite.forward(axons=axons, synapse=Task(prompt="x"),
                                  timeout=12)


def publish(subtensor, wallet, netuid, uids, weights):
    total = sum(weights)
    normed = [w / total for w in weights]
    subtensor.set_weights(wallet=wallet, netuid=netuid, uids=uids,
                          weights=normed)
